use agent_ipc::*;
use anyhow::Result;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

#[tokio::main]
async fn main() -> Result<()> {
    let path = std::env::var("AGENTD_SOCKET").unwrap_or(DEFAULT_SOCKET.into());

    let listener = bind_socket(&path)?;

    eprintln!("mock agentd listening on {path}");

    loop {
        let (stream, _) = listener.accept().await?;

        tokio::spawn(async move {
            if let Err(error) = handle(stream).await {
                eprintln!("connection error: {error}");
            }
        });
    }
}

// Creates a Unix socket with owner-only permissions.
fn bind_socket(path: &str) -> Result<UnixListener> {
    // Refuse to overwrite any existing filesystem entry.
    match std::fs::symlink_metadata(path) {
        Ok(_) => anyhow::bail!(
            "Socket path already exists: {path}. Remove it manually only after verifying it is stale."
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let listener = UnixListener::bind(path)?;

    // Restrict socket access to its owner.
    use std::os::unix::fs::PermissionsExt;

    if let Err(error) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
        drop(listener);
        let _ = std::fs::remove_file(path);
        return Err(error.into());
    }

    Ok(listener)
}

// Handles incoming client requests.
async fn handle(stream: UnixStream) -> Result<()> {
    // Identity comes from the kernel, never from the message.
    let uid = stream.peer_cred()?.uid();

    let (rd, mut wr) = stream.into_split();

    let mut reader = BufReader::new(rd.take(MAX_MESSAGE as u64 + 1));
    let mut buf = Vec::new();

    loop {
        buf.clear();

        reader.get_mut().set_limit(MAX_MESSAGE as u64 + 1);

        let n = reader.read_until(0, &mut buf).await?;

        if n == 0 {
            return Ok(());
        }

        let reply = if buf.last() != Some(&0) {
            Reply::err(ERR_INVALID)
        } else {
            buf.pop();

            match serde_json::from_slice::<Call>(&buf) {
                Ok(call) if call.method == "org.agenticos.agentd.v1.Ping" => ping_reply(uid),
                Ok(_) => Reply::err(ERR_UNKNOWN_METHOD),
                Err(_) => Reply::err(ERR_INVALID),
            }
        };

        let mut output = serde_json::to_vec(&reply)?;
        output.push(0);

        wr.write_all(&output).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    // Generates a unique temporary socket path for each test.
    fn temporary_socket_path() -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "agentic-os-test-{}-{}.sock",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ))
    }

    // Helper to send a request and receive its response.
    async fn send_request(request: &[u8]) -> Reply {
        let (mut client, server) = UnixStream::pair().expect("Unix socket pair should be created");

        let server_task = tokio::spawn(handle(server));

        client
            .write_all(request)
            .await
            .expect("Request should be sent");

        let mut reader = BufReader::new(client);
        let mut response = Vec::new();

        reader
            .read_until(0, &mut response)
            .await
            .expect("Response should be received");

        drop(reader);

        server_task
            .await
            .expect("Server task should complete")
            .expect("Server handler should succeed");

        assert_eq!(response.pop(), Some(0));

        serde_json::from_slice(&response).expect("Response should contain valid JSON")
    }

    // Test 1: Ping request.
    #[tokio::test]
    async fn ping_request_returns_successful_reply() {
        let request = br#"{"method":"org.agenticos.agentd.v1.Ping"}"#;

        let mut request = request.to_vec();
        request.push(0);

        let reply = send_request(&request).await;

        assert!(reply.error.is_none());

        let parameters = reply.parameters.expect("Ping parameters should exist");

        assert_eq!(parameters["daemon_version"], "0.1.0-mock");
        assert_eq!(parameters["api_versions"][0], "v1");
    }

    // Test 2: Unknown methods are rejected.
    #[tokio::test]
    async fn unknown_method_returns_method_not_found() {
        let request = br#"{"method":"org.agenticos.agentd.v1.Unknown"}"#;

        let mut request = request.to_vec();
        request.push(0);

        let reply = send_request(&request).await;

        assert_eq!(reply.error.as_deref(), Some(ERR_UNKNOWN_METHOD));
        assert!(reply.parameters.is_none());
    }

    // Test 3: Invalid JSON is rejected.
    #[tokio::test]
    async fn invalid_json_returns_invalid_request() {
        let request = b"{invalid-json}\0";

        let reply = send_request(request).await;

        assert_eq!(reply.error.as_deref(), Some(ERR_INVALID));
        assert!(reply.parameters.is_none());
    }

    // Test 4: Oversized messages are rejected.
    #[tokio::test]
    async fn oversized_message_returns_invalid_request() {
        let request = vec![b'a'; MAX_MESSAGE + 1];

        let reply = send_request(&request).await;

        assert_eq!(reply.error.as_deref(), Some(ERR_INVALID));
        assert!(reply.parameters.is_none());
    }

    // Test 5: Socket is created with owner-only permissions.
    #[tokio::test]
    async fn bind_socket_creates_socket_with_owner_only_permissions() {
        let path = temporary_socket_path();
        let path_string = path.to_str().expect("Valid temporary path");

        let listener = bind_socket(path_string).expect("Socket should be created successfully");

        let metadata = std::fs::symlink_metadata(&path).expect("Socket metadata should exist");

        assert!(metadata.file_type().is_socket());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

        drop(listener);

        std::fs::remove_file(&path).expect("Test socket should be removed");
    }

    // Test 6: Existing files are not overwritten.
    #[test]
    fn bind_socket_rejects_existing_file_without_overwriting_it() {
        let path = temporary_socket_path();

        std::fs::write(&path, "keep this file").expect("Test file should be created");

        let path_string = path.to_str().expect("Valid temporary path");

        let result = bind_socket(path_string);

        assert!(result.is_err());

        let contents =
            std::fs::read_to_string(&path).expect("Existing file should remain readable");

        assert_eq!(contents, "keep this file");

        std::fs::remove_file(&path).expect("Test file should be removed");
    }
}
