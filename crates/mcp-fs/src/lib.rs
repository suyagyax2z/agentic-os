//! Workspace-confined file operations for agent tools.
//!
//! Every path is resolved by the kernel relative to the workspace directory
//! handle using `openat2` with BENEATH | NO_SYMLINKS | NO_MAGICLINKS, so `..`,
//! absolute paths and symlinks cannot leave the workspace. Requires Linux 5.6+.
//!
//! Limits: writes are not atomic, parent directories must already exist, and
//! the workspace root path itself is trusted configuration.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{Dir, FileType, Mode, OFlags, ResolveFlags, fstat, openat2};

/// Largest file that may be read or written.
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Debug)]
pub enum FsError {
    InvalidPath,
    NotRegularFile,
    TooLarge,
    Io(std::io::Error),
}

impl From<std::io::Error> for FsError {
    fn from(error: std::io::Error) -> Self {
        FsError::Io(error)
    }
}

impl From<rustix::io::Errno> for FsError {
    fn from(errno: rustix::io::Errno) -> Self {
        FsError::Io(errno.into())
    }
}

/// A directory that all operations are confined to.
pub struct Workspace {
    root: OwnedFd,
}

impl Workspace {
    /// Open the workspace root. The root path is trusted configuration.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, FsError> {
        let file = File::open(root)?;
        if !file.metadata()?.is_dir() {
            return Err(FsError::InvalidPath);
        }
        Ok(Self {
            root: OwnedFd::from(file),
        })
    }

    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, FsError> {
        let fd = self.open_beneath(path, OFlags::RDONLY, Mode::empty())?;
        require_regular(&fd)?;

        let mut data = Vec::new();
        File::from(fd)
            .take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut data)?;
        if data.len() as u64 > MAX_FILE_BYTES {
            return Err(FsError::TooLarge);
        }
        Ok(data)
    }

    /// Create or replace a regular file. Never follows symlinks.
    pub fn write_file(&self, path: &str, contents: &[u8]) -> Result<(), FsError> {
        if contents.len() as u64 > MAX_FILE_BYTES {
            return Err(FsError::TooLarge);
        }
        // No O_TRUNC: the file type is checked before anything is destroyed.
        let fd = self.open_beneath(
            path,
            OFlags::WRONLY | OFlags::CREATE,
            Mode::RUSR | Mode::WUSR,
        )?;
        require_regular(&fd)?;

        let mut file = File::from(fd);
        file.set_len(0)?;
        file.write_all(contents)?;
        Ok(())
    }

    /// List entry names in a directory, sorted. Use "." for the root.
    pub fn list_dir(&self, path: &str) -> Result<Vec<String>, FsError> {
        let fd = self.open_beneath(path, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())?;

        let mut names = Vec::new();
        for entry in Dir::read_from(&fd)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name != "." && name != ".." {
                names.push(name);
            }
        }
        names.sort();
        Ok(names)
    }

    fn open_beneath(&self, path: &str, flags: OFlags, mode: Mode) -> Result<OwnedFd, FsError> {
        validate(path)?;
        Ok(openat2(
            &self.root,
            path,
            // NONBLOCK so opening a FIFO can never hang the server.
            flags | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK,
            mode,
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )?)
    }
}

/// Cheap early rejection. The kernel flags above are the real protection.
fn validate(path: &str) -> Result<(), FsError> {
    if path.is_empty()
        || path.contains('\0')
        || path.starts_with('/')
        || path.split('/').any(|part| part == "..")
    {
        return Err(FsError::InvalidPath);
    }
    Ok(())
}

fn require_regular(fd: &OwnedFd) -> Result<(), FsError> {
    let stat = fstat(fd)?;
    if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile {
        Ok(())
    } else {
        Err(FsError::NotRegularFile)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(1);

    /// base/ws is the workspace; base/outside* must never be touched.
    struct Fixture {
        base: PathBuf,
        ws: Workspace,
    }

    impl Fixture {
        fn new() -> Self {
            let base = std::env::temp_dir().join(format!(
                "mcp-fs-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(base.join("ws")).unwrap();
            std::fs::write(base.join("outside.txt"), "SECRET").unwrap();
            std::fs::create_dir(base.join("outside_dir")).unwrap();
            std::fs::write(base.join("outside_dir/secret.txt"), "SECRET").unwrap();
            let ws = Workspace::open(base.join("ws")).unwrap();
            Self { base, ws }
        }

        fn inside(&self, name: &str) -> PathBuf {
            self.base.join("ws").join(name)
        }

        fn outside_unchanged(&self) -> bool {
            std::fs::read_to_string(self.base.join("outside.txt")).unwrap() == "SECRET"
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    #[test]
    fn reads_writes_and_lists() {
        let f = Fixture::new();
        f.ws.write_file("a.txt", b"hello").unwrap();
        std::fs::create_dir(f.inside("sub")).unwrap();
        f.ws.write_file("sub/b.txt", b"x").unwrap();

        assert_eq!(f.ws.read_file("a.txt").unwrap(), b"hello");
        assert_eq!(f.ws.read_file("sub/b.txt").unwrap(), b"x");
        assert_eq!(f.ws.list_dir(".").unwrap(), vec!["a.txt", "sub"]);
        assert_eq!(f.ws.list_dir("sub").unwrap(), vec!["b.txt"]);
    }

    #[test]
    fn write_replaces_existing_content() {
        let f = Fixture::new();
        f.ws.write_file("a.txt", b"long content").unwrap();
        f.ws.write_file("a.txt", b"short").unwrap();
        assert_eq!(f.ws.read_file("a.txt").unwrap(), b"short");
    }

    #[test]
    fn rejects_parent_traversal() {
        let f = Fixture::new();
        assert!(matches!(
            f.ws.read_file("../outside.txt"),
            Err(FsError::InvalidPath)
        ));
        assert!(matches!(
            f.ws.read_file("sub/../../outside.txt"),
            Err(FsError::InvalidPath)
        ));
        assert!(f.ws.write_file("../evil.txt", b"x").is_err());
        assert!(!f.base.join("evil.txt").exists());
    }

    #[test]
    fn rejects_absolute_empty_and_nul_paths() {
        let f = Fixture::new();
        let absolute = f.base.join("outside.txt");
        assert!(f.ws.read_file(absolute.to_str().unwrap()).is_err());
        assert!(f.ws.read_file("").is_err());
        assert!(f.ws.read_file("a\0b").is_err());
    }

    #[test]
    fn final_symlink_to_outside_is_refused() {
        let f = Fixture::new();
        symlink(f.base.join("outside.txt"), f.inside("link")).unwrap();

        assert!(f.ws.read_file("link").is_err());
        assert!(f.ws.write_file("link", b"OVERWRITTEN").is_err());
        assert!(f.outside_unchanged());
    }

    #[test]
    fn symlink_directory_in_the_middle_is_refused() {
        let f = Fixture::new();
        symlink(f.base.join("outside_dir"), f.inside("dirlink")).unwrap();

        assert!(f.ws.read_file("dirlink/secret.txt").is_err());
        assert!(f.ws.write_file("dirlink/new.txt", b"x").is_err());
        assert!(f.ws.list_dir("dirlink").is_err());
        assert!(!f.base.join("outside_dir/new.txt").exists());
    }

    #[test]
    fn symlink_staying_inside_is_also_refused() {
        let f = Fixture::new();
        f.ws.write_file("real.txt", b"ok").unwrap();
        symlink("real.txt", f.inside("alias")).unwrap();
        assert!(f.ws.read_file("alias").is_err());
    }

    #[test]
    fn fifo_is_not_a_regular_file() {
        let f = Fixture::new();
        rustix::fs::mkfifoat(&f.ws.root, "pipe", Mode::RUSR | Mode::WUSR).unwrap();

        assert!(f.ws.read_file("pipe").is_err());
        assert!(f.ws.write_file("pipe", b"x").is_err());
    }

    #[test]
    fn oversized_read_and_write_are_refused() {
        let f = Fixture::new();
        let big = vec![b'a'; MAX_FILE_BYTES as usize + 1];

        assert!(matches!(
            f.ws.write_file("big.txt", &big),
            Err(FsError::TooLarge)
        ));
        std::fs::write(f.inside("big.txt"), &big).unwrap();
        assert!(matches!(f.ws.read_file("big.txt"), Err(FsError::TooLarge)));
    }

    #[test]
    fn missing_parent_and_wrong_types_fail() {
        let f = Fixture::new();
        f.ws.write_file("a.txt", b"x").unwrap();

        assert!(f.ws.write_file("nope/a.txt", b"x").is_err());
        assert!(f.ws.list_dir("a.txt").is_err());
        assert!(f.ws.read_file(".").is_err());
    }
}
