//! MCP gateway connection server.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde_json::Value;
use tokio::net::UnixStream;

use crate::audit::AuditSink;
use crate::dispatcher::Dispatcher;
use crate::executor::ToolExecutor;
use crate::frame::{FrameError, read_frame, write_frame};
use crate::gate::ToolCallGate;
use crate::socket::TaskSocket;
use crate::task::TaskRegistry;
use crate::transport::{TransportError, verify_peer};
use crate::{INVALID_REQUEST, PARSE_ERROR, RpcError, RpcId, RpcRequest, RpcResponse};

static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

/// Longest a single frame read or write may take.
const IO_TIMEOUT: Duration = Duration::from_secs(300);

/// Errors returned by the MCP gateway server.
#[derive(Debug)]
pub enum ServerError {
    Accept(io::Error),
    Peer(TransportError),
    Frame(FrameError),
    Serialize(serde_json::Error),
    Timeout,
    TaskMismatch,
}

/// Serves authenticated MCP connections using trusted gateway components.
pub struct GatewayServer<'a> {
    registry: &'a TaskRegistry,
    gate: &'a ToolCallGate,
    audit_sink: &'a dyn AuditSink,
    executor: &'a dyn ToolExecutor,
    io_timeout: Duration,
}

impl<'a> GatewayServer<'a> {
    pub fn new(
        registry: &'a TaskRegistry,
        gate: &'a ToolCallGate,
        audit_sink: &'a dyn AuditSink,
        executor: &'a dyn ToolExecutor,
    ) -> Self {
        Self {
            registry,
            gate,
            audit_sink,
            executor,
            io_timeout: IO_TIMEOUT,
        }
    }

    /// Override the read and write timeout.
    pub fn with_io_timeout(mut self, io_timeout: Duration) -> Self {
        self.io_timeout = io_timeout;
        self
    }

    /// Serve up to four connections at once; further clients wait in the backlog.
    pub async fn serve_socket(&self, socket: &TaskSocket) -> Result<(), ServerError> {
        tokio::try_join!(
            self.accept_loop(socket),
            self.accept_loop(socket),
            self.accept_loop(socket),
            self.accept_loop(socket),
        )?;
        Ok(())
    }

    async fn accept_loop(&self, socket: &TaskSocket) -> Result<(), ServerError> {
        loop {
            let (stream, _) = socket
                .listener()
                .accept()
                .await
                .map_err(ServerError::Accept)?;

            // A failed client must not stop the listening server.
            if let Err(error) = self.handle_connection(stream, socket.task_id()).await {
                eprintln!("mcp-gateway: connection ended: {error:?}");
            }
        }
    }

    /// Authenticate and serve one connection until EOF or a transport error.
    pub async fn handle_connection(
        &self,
        mut stream: UnixStream,
        expected_task_id: &str,
    ) -> Result<(), ServerError> {
        let (task, peer_context) = verify_peer(&stream, self.registry, "connection-bootstrap")
            .map_err(ServerError::Peer)?;

        if task.task_id() != expected_task_id {
            return Err(ServerError::TaskMismatch);
        }

        let mut dispatcher = Dispatcher::new();

        loop {
            let read = tokio::time::timeout(self.io_timeout, read_frame(&mut stream))
                .await
                .map_err(|_| ServerError::Timeout)?;
            let Some(payload) = read.map_err(ServerError::Frame)? else {
                return Ok(());
            };

            let value: Value = match serde_json::from_slice(&payload) {
                Ok(value) => value,
                Err(_) => {
                    let response =
                        RpcResponse::failure(None, RpcError::new(PARSE_ERROR, "Parse error"));
                    self.write_response(&mut stream, &response).await?;
                    continue;
                }
            };

            // Batches and positional arrays are not supported.
            if !value.is_object() {
                let response = RpcResponse::failure(
                    None,
                    RpcError::new(INVALID_REQUEST, "Request must be a JSON object"),
                );
                self.write_response(&mut stream, &response).await?;
                continue;
            }

            // An omitted ID means notification; an explicit null ID is invalid.
            if value.get("id").is_some_and(Value::is_null) {
                let response = RpcResponse::failure(
                    None,
                    RpcError::new(INVALID_REQUEST, "Request ID must not be null"),
                );
                self.write_response(&mut stream, &response).await?;
                continue;
            }

            let request: RpcRequest = match serde_json::from_value(value.clone()) {
                Ok(request) => request,
                Err(_) => {
                    let response = RpcResponse::failure(
                        extract_request_id(&value),
                        RpcError::new(INVALID_REQUEST, "Invalid request"),
                    );
                    self.write_response(&mut stream, &response).await?;
                    continue;
                }
            };

            let request_context = peer_context.with_request_id(next_request_id());

            if let Some(response) = dispatcher
                .handle(
                    request,
                    &task,
                    &request_context,
                    self.gate,
                    self.audit_sink,
                    self.executor,
                )
                .await
            {
                self.write_response(&mut stream, &response).await?;
            }
        }
    }

    async fn write_response(
        &self,
        stream: &mut UnixStream,
        response: &RpcResponse,
    ) -> Result<(), ServerError> {
        let payload = serde_json::to_vec(response).map_err(ServerError::Serialize)?;

        tokio::time::timeout(self.io_timeout, write_frame(stream, &payload))
            .await
            .map_err(|_| ServerError::Timeout)?
            .map_err(ServerError::Frame)
    }
}

fn next_request_id() -> String {
    let sequence = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    format!("gateway-{}-{sequence}", std::process::id())
}

fn extract_request_id(value: &Value) -> Option<RpcId> {
    value
        .get("id")
        .and_then(|id| serde_json::from_value(id.clone()).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::audit::JsonlAuditSink;
    use crate::executor::ToolFuture;
    use crate::policy::{PolicyEngine, ToolPermission};
    use crate::registry::ToolRegistry;
    use crate::task::TaskRegistration;

    use serde_json::json;
    use std::collections::BTreeSet;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    use tokio::time::timeout;

    const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"server-test","version":"1"}}}"#;
    const READY: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;

    #[derive(Default)]
    struct TestExecutor {
        calls: AtomicUsize,
    }

    impl ToolExecutor for TestExecutor {
        fn execute<'a>(&'a self, _name: &'a str, _arguments: Value) -> ToolFuture<'a> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(json!({ "forecast": "sunny" })) })
        }
    }

    struct Fixture {
        registry: TaskRegistry,
        gate: ToolCallGate,
        sink: JsonlAuditSink<Vec<u8>>,
        executor: TestExecutor,
    }

    impl Fixture {
        /// A fixture whose task registry is empty.
        fn unregistered() -> Self {
            let mut tools = ToolRegistry::new();
            tools
                .register(
                    "weather",
                    "Get weather information.",
                    json!({
                        "type": "object",
                        "properties": { "city": { "type": "string" } },
                        "required": ["city"],
                        "additionalProperties": false
                    }),
                )
                .unwrap();
            let policy = PolicyEngine::new([ToolPermission {
                task_id: "task-001".into(),
                tool_name: "weather".into(),
            }]);

            Self {
                registry: TaskRegistry::new(),
                gate: ToolCallGate::new(tools, policy),
                sink: JsonlAuditSink::new(Vec::new()),
                executor: TestExecutor::default(),
            }
        }

        /// Registers this test process using its real kernel credentials.
        fn new() -> Self {
            let mut fixture = Self::unregistered();
            // SAFETY: geteuid and getegid take no arguments and cannot fail.
            let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
            let task = TaskRegistration::new("task-001", std::process::id(), uid, gid).unwrap();
            fixture.registry.register(task).unwrap();
            fixture
        }

        fn server(&self) -> GatewayServer<'_> {
            GatewayServer::new(&self.registry, &self.gate, &self.sink, &self.executor)
        }
    }

    /// Sends all frames, closes the write half, and collects every response.
    async fn exchange(server: &GatewayServer<'_>, requests: &[&str]) -> Vec<Value> {
        let (mut client, stream) = UnixStream::pair().unwrap();
        let client_side = async {
            for request in requests {
                write_frame(&mut client, request.as_bytes()).await.unwrap();
            }
            client.shutdown().await.unwrap();

            let mut responses = Vec::new();
            while let Some(payload) = read_frame(&mut client).await.unwrap() {
                responses.push(serde_json::from_slice(&payload).unwrap());
            }
            responses
        };

        let (served, responses) = timeout(Duration::from_secs(5), async {
            tokio::join!(server.handle_connection(stream, "task-001"), client_side)
        })
        .await
        .expect("server test timed out");

        served.expect("connection should end cleanly");
        responses
    }

    #[tokio::test]
    async fn initialize_round_trips_over_frames() {
        let fixture = Fixture::new();
        let responses = exchange(&fixture.server(), &[INIT]).await;

        assert_eq!(responses.len(), 1);
        assert_eq!(responses[0]["id"], 1);
        assert_eq!(responses[0]["result"]["protocolVersion"], "2025-11-25");
    }

    #[tokio::test]
    async fn malformed_json_returns_parse_error_and_continues() {
        let fixture = Fixture::new();
        let responses = exchange(&fixture.server(), &["{not json", INIT]).await;

        assert_eq!(responses.len(), 2);
        assert_eq!(responses[0]["error"]["code"], PARSE_ERROR);
        assert!(responses[0]["id"].is_null());
        assert_eq!(responses[1]["id"], 1);
    }

    #[tokio::test]
    async fn invalid_envelope_keeps_the_request_id() {
        let fixture = Fixture::new();
        let responses = exchange(&fixture.server(), &[r#"{"jsonrpc":"2.0","id":7}"#]).await;

        assert_eq!(responses.len(), 1);
        assert_eq!(responses[0]["error"]["code"], INVALID_REQUEST);
        assert_eq!(responses[0]["id"], 7);
    }

    #[tokio::test]
    async fn explicit_null_id_is_rejected() {
        let fixture = Fixture::new();
        let request = r#"{"jsonrpc":"2.0","id":null,"method":"tools/list"}"#;
        let responses = exchange(&fixture.server(), &[request]).await;

        assert_eq!(responses.len(), 1);
        assert_eq!(responses[0]["error"]["code"], INVALID_REQUEST);
    }

    #[tokio::test]
    async fn notification_gets_no_response() {
        let fixture = Fixture::new();
        let responses = exchange(&fixture.server(), &[INIT, READY]).await;

        assert_eq!(responses.len(), 1);
    }

    #[tokio::test]
    async fn unregistered_peer_is_rejected() {
        let fixture = Fixture::unregistered();
        let (_client, stream) = UnixStream::pair().unwrap();

        let result = timeout(
            Duration::from_secs(5),
            fixture.server().handle_connection(stream, "task-001"),
        )
        .await
        .expect("server test timed out");

        assert!(matches!(result, Err(ServerError::Peer(_))));
    }

    #[tokio::test]
    async fn each_tool_call_gets_its_own_audit_id() {
        let fixture = Fixture::new();
        // Both calls reuse one client ID, so audit IDs cannot come from the client.
        let call = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"weather","arguments":{"city":"Panauti"}}}"#;
        let responses = exchange(&fixture.server(), &[INIT, READY, call, call]).await;

        assert_eq!(responses.len(), 3);
        assert_eq!(fixture.executor.calls.load(Ordering::SeqCst), 2);

        let log = String::from_utf8(fixture.sink.into_inner().unwrap()).unwrap();
        let ids: BTreeSet<String> = log
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .map(|event| event["request_id"].as_str().unwrap().to_owned())
            .collect();

        assert_eq!(ids.len(), 2);
        assert!(ids.iter().all(|id| id.starts_with("gateway-")));
    }

    #[tokio::test]
    async fn idle_connection_times_out() {
        let fixture = Fixture::new();
        let server = fixture.server().with_io_timeout(Duration::from_millis(50));
        let (_client, stream) = UnixStream::pair().unwrap();

        let result = timeout(
            Duration::from_secs(5),
            server.handle_connection(stream, "task-001"),
        )
        .await
        .expect("server test timed out");

        assert!(matches!(result, Err(ServerError::Timeout)));
    }

    #[tokio::test]
    async fn idle_client_does_not_block_another() {
        let fixture = Fixture::new();
        let server = fixture.server();
        let path = std::env::temp_dir().join(format!("mcp-gw-test-{}", std::process::id()));
        let directory = crate::socket::SocketDirectory::create(&path).unwrap();
        let socket = directory.bind_task_socket("task-001").unwrap();

        let clients = async {
            let _idle = UnixStream::connect(socket.path()).await.unwrap();
            let mut active = UnixStream::connect(socket.path()).await.unwrap();
            write_frame(&mut active, INIT.as_bytes()).await.unwrap();
            read_frame(&mut active).await.unwrap().expect("a response")
        };

        timeout(Duration::from_secs(5), async {
            tokio::select! {
                _ = server.serve_socket(&socket) => panic!("server stopped"),
                _ = clients => {}
            }
        })
        .await
        .expect("second client was blocked");

        drop(socket);
        let _ = std::fs::remove_dir(&path);
    }

    #[tokio::test]
    async fn array_requests_are_rejected() {
        let fixture = Fixture::new();
        let request = r#"["2.0","tools/list",null,1]"#;
        let responses = exchange(&fixture.server(), &[request]).await;

        assert_eq!(responses.len(), 1);
        assert_eq!(responses[0]["error"]["code"], INVALID_REQUEST);
    }

    #[tokio::test]
    async fn peer_cannot_use_another_tasks_socket() {
        let fixture = Fixture::new();
        let (_client, stream) = UnixStream::pair().unwrap();

        let result = timeout(
            Duration::from_secs(5),
            fixture.server().handle_connection(stream, "task-002"),
        )
        .await
        .expect("server test timed out");

        assert!(matches!(result, Err(ServerError::TaskMismatch)));
    }

    struct HangingExecutor;

    impl ToolExecutor for HangingExecutor {
        fn execute<'a>(&'a self, _name: &'a str, _arguments: Value) -> ToolFuture<'a> {
            Box::pin(std::future::pending())
        }
    }

    #[tokio::test]
    async fn hanging_tool_times_out_and_is_audited() {
        use crate::audit::AuditReason;

        let mut fixture = Fixture::new();
        fixture.gate = fixture
            .gate
            .with_execution_timeout(Duration::from_millis(50));
        let server = GatewayServer::new(
            &fixture.registry,
            &fixture.gate,
            &fixture.sink,
            &HangingExecutor,
        );
        let call = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"weather","arguments":{"city":"Panauti"}}}"#;

        let responses = exchange(&server, &[INIT, READY, call]).await;
        assert_eq!(responses[1]["result"]["isError"], true);

        let log = String::from_utf8(fixture.sink.into_inner().unwrap()).unwrap();
        let last: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
        let expected = serde_json::to_value(AuditReason::ExecutionTimedOut).unwrap();
        assert_eq!(last["reason"], expected);
    }
}
