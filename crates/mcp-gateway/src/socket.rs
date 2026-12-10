//! Secure Unix socket directory and lifecycle management.

use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::net::UnixListener;

static NEXT_SOCKET_ID: AtomicU64 = AtomicU64::new(1);

/// Errors from socket lifecycle management.
#[derive(Debug)]
pub enum SocketError {
    Io(io::Error),
    InvalidTaskId,
    ExistingPath(PathBuf),
    InvalidSocketPath(PathBuf),
}

/// Owns a private runtime directory for MCP task sockets.
#[derive(Debug)]
pub struct SocketDirectory {
    path: PathBuf,
}

impl SocketDirectory {
    /// Creates or verifies a private runtime directory.
    ///
    /// The directory must not be a symlink and must belong to the
    /// current effective user.
    pub fn create(path: impl AsRef<Path>) -> Result<Self, SocketError> {
        let path = path.as_ref().to_path_buf();

        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if !metadata.file_type().is_dir() {
                    return Err(SocketError::InvalidSocketPath(path));
                }

                if metadata.uid() != effective_uid() {
                    return Err(SocketError::InvalidSocketPath(path));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match fs::create_dir(&path) {
                    Ok(()) => {}
                    Err(create_error) if create_error.kind() == io::ErrorKind::AlreadyExists => {
                        // Another process may have created the path after our
                        // initial check. Revalidate it without following symlinks.
                        let metadata = fs::symlink_metadata(&path).map_err(SocketError::Io)?;

                        if !metadata.file_type().is_dir() || metadata.uid() != effective_uid() {
                            return Err(SocketError::InvalidSocketPath(path));
                        }
                    }
                    Err(create_error) => return Err(SocketError::Io(create_error)),
                }
            }
            Err(error) => return Err(SocketError::Io(error)),
        }

        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).map_err(SocketError::Io)?;

        Ok(Self { path })
    }

    /// Returns the trusted runtime directory path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Creates a server-derived socket path for a registered task.
    pub fn bind_task_socket(&self, task_id: &str) -> Result<TaskSocket, SocketError> {
        if task_id.trim().is_empty()
            || task_id.len() > 128
            || !task_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(SocketError::InvalidTaskId);
        }

        let socket_id = NEXT_SOCKET_ID.fetch_add(1, Ordering::Relaxed);

        let socket_path = self.path.join(format!("{task_id}-{socket_id}.sock"));

        match fs::symlink_metadata(&socket_path) {
            Ok(_) => return Err(SocketError::ExistingPath(socket_path)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(SocketError::Io(error)),
        }

        let listener = UnixListener::bind(&socket_path).map_err(SocketError::Io)?;

        let metadata = match fs::symlink_metadata(&socket_path) {
            Ok(metadata) if metadata.file_type().is_socket() => metadata,
            Ok(_) => {
                drop(listener);
                return Err(SocketError::InvalidSocketPath(socket_path));
            }
            Err(error) => {
                drop(listener);
                return Err(SocketError::Io(error));
            }
        };

        let device_id = metadata.dev();
        let inode = metadata.ino();

        if let Err(error) = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600)) {
            drop(listener);
            remove_socket_if_owned(&socket_path, device_id, inode);
            return Err(SocketError::Io(error));
        }

        Ok(TaskSocket {
            task_id: task_id.to_owned(),
            listener: Some(listener),
            path: socket_path,
            device_id,
            inode,
        })
    }
}

/// A socket whose filesystem entry is cleaned up when dropped.
#[derive(Debug)]
pub struct TaskSocket {
    task_id: String,
    listener: Option<UnixListener>,
    path: PathBuf,
    device_id: u64,
    inode: u64,
}

impl TaskSocket {
    /// The only task allowed to use this socket.
    pub fn task_id(&self) -> &str {
        &self.task_id
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn listener(&self) -> &UnixListener {
        self.listener
            .as_ref()
            .expect("TaskSocket listener is present until drop")
    }
}

impl Drop for TaskSocket {
    fn drop(&mut self) {
        // Close the listener before removing its filesystem entry.
        self.listener.take();

        remove_socket_if_owned(&self.path, self.device_id, self.inode);
    }
}

fn remove_socket_if_owned(path: &Path, device_id: u64, inode: u64) {
    if let Ok(metadata) = fs::symlink_metadata(path)
        && metadata.file_type().is_socket()
        && metadata.dev() == device_id
        && metadata.ino() == inode
    {
        let _ = fs::remove_file(path);
    }
}

#[cfg(target_os = "linux")]
fn effective_uid() -> u32 {
    // SAFETY: geteuid takes no arguments and has no memory-safety requirements.
    unsafe { libc::geteuid() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(1);

    fn temporary_directory() -> PathBuf {
        std::env::temp_dir().join(format!(
            "mcp-gateway-test-{}-{}",
            std::process::id(),
            NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[tokio::test]
    async fn creates_private_runtime_directory() {
        let path = temporary_directory();

        let directory = SocketDirectory::create(&path).unwrap();

        let metadata = fs::symlink_metadata(&path).unwrap();

        assert!(metadata.file_type().is_dir());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);

        drop(directory);
        fs::remove_dir_all(path).unwrap();
    }

    #[tokio::test]
    async fn creates_owner_only_task_socket() {
        let directory_path = temporary_directory();
        let directory = SocketDirectory::create(&directory_path).unwrap();

        let socket = directory.bind_task_socket("task-001").unwrap();

        let metadata = fs::symlink_metadata(socket.path()).unwrap();

        assert!(metadata.file_type().is_socket());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

        drop(socket);
        assert!(!directory_path.join("task-001-1.sock").exists());

        drop(directory);
        fs::remove_dir_all(directory_path).unwrap();
    }

    #[tokio::test]
    async fn does_not_remove_replacement_socket_on_drop() {
        let directory_path = temporary_directory();
        let directory = SocketDirectory::create(&directory_path).unwrap();

        let socket = directory.bind_task_socket("task-replacement").unwrap();
        let socket_path = socket.path().to_path_buf();

        // Simulate replacement of the original filesystem entry.
        fs::remove_file(&socket_path).unwrap();

        let replacement = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();

        let replacement_metadata = fs::symlink_metadata(&socket_path).unwrap();
        let replacement_inode = replacement_metadata.ino();

        drop(socket);

        // Dropping the original TaskSocket must preserve the replacement.
        let after_drop = fs::symlink_metadata(&socket_path).unwrap();

        assert!(after_drop.file_type().is_socket());
        assert_eq!(after_drop.ino(), replacement_inode);

        drop(replacement);
        fs::remove_file(&socket_path).unwrap();

        drop(directory);
        fs::remove_dir_all(directory_path).unwrap();
    }

    #[tokio::test]
    async fn rejects_invalid_task_id() {
        let directory_path = temporary_directory();
        let directory = SocketDirectory::create(&directory_path).unwrap();

        let result = directory.bind_task_socket("../outside");

        assert!(matches!(result, Err(SocketError::InvalidTaskId)));

        drop(directory);
        fs::remove_dir_all(directory_path).unwrap();
    }

    #[tokio::test]
    async fn refuses_existing_runtime_file() {
        let directory_path = temporary_directory();
        fs::create_dir_all(&directory_path).unwrap();

        let file_path = directory_path.join("not-a-directory");
        fs::write(&file_path, "preserve").unwrap();

        let result = SocketDirectory::create(&file_path);

        assert!(matches!(result, Err(SocketError::InvalidSocketPath(_))));

        assert_eq!(fs::read_to_string(&file_path).unwrap(), "preserve");

        fs::remove_dir_all(directory_path).unwrap();
    }
}
