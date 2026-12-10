//! JSON-RPC dispatcher for the internal MCP gateway protocol profile.

use serde_json::{Value, json};

use crate::audit::AuditSink;
use crate::executor::ToolExecutor;
use crate::gate::{AuditContext, GateError, ToolCallGate, VerifiedTaskIdentity};
use crate::{
    INTERNAL_ERROR, INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND, RpcError, RpcId, RpcRequest,
    RpcResponse,
};

/// MCP lifecycle version supported by this gateway.
pub const SUPPORTED_PROTOCOL_VERSION: &str = "2025-11-25";

/// JSON-RPC server error used when initialization has not completed.
pub const SERVER_NOT_INITIALIZED: i32 = -32002;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnectionState {
    AwaitingInitialize,
    AwaitingInitialized,
    Ready,
}

/// Dispatches requests for one authenticated client connection.
///
/// Create one dispatcher per task connection. The task identity and audit
/// context must come from trusted server-side transport verification.
pub struct Dispatcher {
    state: ConnectionState,
}

impl Dispatcher {
    pub fn new() -> Self {
        Self {
            state: ConnectionState::AwaitingInitialize,
        }
    }

    /// Handle one parsed JSON-RPC request.
    ///
    /// Notifications intentionally produce no response.
    pub async fn handle(
        &mut self,
        request: RpcRequest,
        task: &VerifiedTaskIdentity,
        context: &AuditContext,
        gate: &ToolCallGate,
        audit_sink: &dyn AuditSink,
        executor: &dyn ToolExecutor,
    ) -> Option<RpcResponse> {
        let id = request.id.clone();

        if let Err(message) = request.validate() {
            return Some(RpcResponse::failure(
                id,
                RpcError::new(INVALID_REQUEST, message),
            ));
        }

        if request.is_notification() {
            if request.method == "notifications/initialized"
                && self.state == ConnectionState::AwaitingInitialized
            {
                self.state = ConnectionState::Ready;
            }

            return None;
        }

        let id = id.expect("a non-notification request has an ID");

        if request.method == "initialize" {
            if self.state != ConnectionState::AwaitingInitialize {
                return Some(Self::failure(
                    id,
                    INVALID_REQUEST,
                    "Connection has already been initialized",
                ));
            }

            let Some(params) = request.params.as_ref().filter(|value| value.is_object()) else {
                return Some(Self::failure(
                    id,
                    INVALID_PARAMS,
                    "Initialize parameters must be an object",
                ));
            };

            if !params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .is_some_and(|version| !version.is_empty())
                || !params.get("capabilities").is_some_and(Value::is_object)
                || !params.get("clientInfo").is_some_and(Value::is_object)
            {
                return Some(Self::failure(
                    id,
                    INVALID_PARAMS,
                    "Initialize parameters are missing required fields",
                ));
            }

            self.state = ConnectionState::AwaitingInitialized;

            return Some(RpcResponse::success(
                Some(id),
                json!({
                    "protocolVersion": SUPPORTED_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "agentic-os-mcp-gateway",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            ));
        }

        if self.state != ConnectionState::Ready {
            return Some(Self::failure(
                id,
                SERVER_NOT_INITIALIZED,
                "Server has not completed initialization",
            ));
        }

        match request.method.as_str() {
            "tools/list" => {
                let tools: Vec<Value> = gate
                    .list_tools()
                    .into_iter()
                    .map(|tool| {
                        json!({
                            "name": tool.name,
                            "description": tool.description,
                            "inputSchema": tool.input_schema
                        })
                    })
                    .collect();

                Some(RpcResponse::success(Some(id), json!({ "tools": tools })))
            }

            "tools/call" => {
                let Some(params) = request.params.as_ref().filter(|value| value.is_object()) else {
                    return Some(Self::failure(
                        id,
                        INVALID_PARAMS,
                        "Tool call parameters must be an object",
                    ));
                };

                let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                    return Some(Self::failure(id, INVALID_PARAMS, "Tool name is required"));
                };

                let arguments = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                if !arguments.is_object() {
                    return Some(Self::failure(
                        id,
                        INVALID_PARAMS,
                        "Tool arguments must be an object",
                    ));
                }

                let result = gate
                    .execute_call_with_audit(
                        task, context, tool_name, arguments, audit_sink, executor,
                    )
                    .await;

                match result {
                    Ok(value) => Some(RpcResponse::success(
                        Some(id),
                        Self::tool_result(value.to_string(), false),
                    )),
                    Err(GateError::UnknownTool(_))
                    | Err(GateError::Policy(_))
                    | Err(GateError::InvalidArguments(_)) => Some(RpcResponse::success(
                        Some(id),
                        Self::tool_result("Tool call rejected.".into(), true),
                    )),
                    Err(GateError::Execution(_)) => Some(RpcResponse::success(
                        Some(id),
                        Self::tool_result("Tool execution failed.".into(), true),
                    )),
                    Err(GateError::Registry(_)) | Err(GateError::AuditWrite(_)) => {
                        Some(Self::failure(id, INTERNAL_ERROR, "Internal gateway error"))
                    }
                }
            }

            _ => Some(Self::failure(id, METHOD_NOT_FOUND, "Method not found")),
        }
    }

    fn tool_result(text: String, is_error: bool) -> Value {
        json!({
            "content": [
                {
                    "type": "text",
                    "text": text
                }
            ],
            "isError": is_error
        })
    }

    fn failure(id: RpcId, code: i32, message: &str) -> RpcResponse {
        RpcResponse::failure(Some(id), RpcError::new(code, message))
    }
}

impl Default for Dispatcher {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::JSONRPC_VERSION;
    use crate::audit::JsonlAuditSink;
    use crate::executor::ToolFuture;
    use crate::gate::VerifiedTaskIdentity;
    use crate::policy::{PolicyEngine, ToolPermission};
    use crate::registry::ToolRegistry;

    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TestExecutor {
        calls: AtomicUsize,
    }

    impl TestExecutor {
        fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
            }
        }

        fn call_count(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl ToolExecutor for TestExecutor {
        fn execute<'a>(&'a self, _tool_name: &'a str, _arguments: Value) -> ToolFuture<'a> {
            self.calls.fetch_add(1, Ordering::SeqCst);

            Box::pin(async {
                Ok(json!({
                    "forecast": "sunny"
                }))
            })
        }
    }

    fn environment() -> (
        Dispatcher,
        VerifiedTaskIdentity,
        AuditContext,
        ToolCallGate,
        JsonlAuditSink<Vec<u8>>,
        TestExecutor,
    ) {
        let mut registry = ToolRegistry::new();

        registry
            .register(
                "weather",
                "Get weather information.",
                json!({
                    "type": "object",
                    "properties": {
                        "city": { "type": "string" }
                    },
                    "required": ["city"],
                    "additionalProperties": false
                }),
            )
            .unwrap();

        let policy = PolicyEngine::new([ToolPermission {
            task_id: "task-001".into(),
            tool_name: "weather".into(),
        }]);

        (
            Dispatcher::new(),
            VerifiedTaskIdentity::from_registered_task("task-001").unwrap(),
            AuditContext::from_verified_peer("request-001", 1234, 1000),
            ToolCallGate::new(registry, policy),
            JsonlAuditSink::new(Vec::<u8>::new()),
            TestExecutor::new(),
        )
    }

    fn request(method: &str, params: Option<Value>, id: Option<RpcId>) -> RpcRequest {
        RpcRequest {
            jsonrpc: JSONRPC_VERSION.into(),
            method: method.into(),
            params,
            id,
        }
    }

    fn request_id() -> Option<RpcId> {
        Some(RpcId::Number(1.into()))
    }

    async fn initialize(
        dispatcher: &mut Dispatcher,
        task: &VerifiedTaskIdentity,
        context: &AuditContext,
        gate: &ToolCallGate,
        sink: &dyn AuditSink,
        executor: &dyn ToolExecutor,
    ) -> RpcResponse {
        dispatcher
            .handle(
                request(
                    "initialize",
                    Some(json!({
                        "protocolVersion": SUPPORTED_PROTOCOL_VERSION,
                        "capabilities": {},
                        "clientInfo": {
                            "name": "dispatcher-test",
                            "version": "0.1.0"
                        }
                    })),
                    request_id(),
                ),
                task,
                context,
                gate,
                sink,
                executor,
            )
            .await
            .unwrap()
    }

    async fn finish_initialization(
        dispatcher: &mut Dispatcher,
        task: &VerifiedTaskIdentity,
        context: &AuditContext,
        gate: &ToolCallGate,
        sink: &dyn AuditSink,
        executor: &dyn ToolExecutor,
    ) {
        let response = initialize(dispatcher, task, context, gate, sink, executor).await;

        assert!(response.error.is_none());

        let response = dispatcher
            .handle(
                request("notifications/initialized", None, None),
                task,
                context,
                gate,
                sink,
                executor,
            )
            .await;

        assert!(response.is_none());
    }

    #[tokio::test]
    async fn initialize_returns_supported_protocol_and_capabilities() {
        let (mut dispatcher, task, context, gate, sink, executor) = environment();

        let response = initialize(&mut dispatcher, &task, &context, &gate, &sink, &executor).await;

        let result = response.result.unwrap();

        assert_eq!(result["protocolVersion"], SUPPORTED_PROTOCOL_VERSION);
        assert!(result["capabilities"]["tools"].is_object());
        assert_eq!(result["serverInfo"]["name"], "agentic-os-mcp-gateway");
        assert!(response.error.is_none());
    }

    #[tokio::test]
    async fn tools_are_unavailable_before_initialization_completes() {
        let (mut dispatcher, task, context, gate, sink, executor) = environment();

        let response = dispatcher
            .handle(
                request("tools/list", None, request_id()),
                &task,
                &context,
                &gate,
                &sink,
                &executor,
            )
            .await
            .unwrap();

        assert_eq!(response.error.unwrap().code, SERVER_NOT_INITIALIZED);
    }

    #[tokio::test]
    async fn initialized_notification_enables_tool_discovery() {
        let (mut dispatcher, task, context, gate, sink, executor) = environment();

        finish_initialization(&mut dispatcher, &task, &context, &gate, &sink, &executor).await;

        let response = dispatcher
            .handle(
                request("tools/list", None, request_id()),
                &task,
                &context,
                &gate,
                &sink,
                &executor,
            )
            .await
            .unwrap();

        let tools = response.result.unwrap()["tools"]
            .as_array()
            .unwrap()
            .clone();

        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "weather");
        assert_eq!(tools[0]["inputSchema"]["type"], "object");
    }

    #[tokio::test]
    async fn authorized_tool_call_executes_successfully() {
        let (mut dispatcher, task, context, gate, sink, executor) = environment();

        finish_initialization(&mut dispatcher, &task, &context, &gate, &sink, &executor).await;

        let response = dispatcher
            .handle(
                request(
                    "tools/call",
                    Some(json!({
                        "name": "weather",
                        "arguments": {
                            "city": "Kathmandu"
                        }
                    })),
                    request_id(),
                ),
                &task,
                &context,
                &gate,
                &sink,
                &executor,
            )
            .await
            .unwrap();

        let result = response.result.unwrap();

        assert_eq!(executor.call_count(), 1);
        assert_eq!(result["isError"], false);
        assert!(
            result["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("sunny")
        );
    }

    #[tokio::test]
    async fn denied_tool_call_never_reaches_executor() {
        let (mut dispatcher, task, context, gate, sink, executor) = environment();

        finish_initialization(&mut dispatcher, &task, &context, &gate, &sink, &executor).await;

        let response = dispatcher
            .handle(
                request(
                    "tools/call",
                    Some(json!({
                        "name": "terminal",
                        "arguments": {}
                    })),
                    request_id(),
                ),
                &task,
                &context,
                &gate,
                &sink,
                &executor,
            )
            .await
            .unwrap();

        assert_eq!(executor.call_count(), 0);
        assert_eq!(response.result.unwrap()["isError"], true);
    }

    #[tokio::test]
    async fn invalid_tool_arguments_are_rejected() {
        let (mut dispatcher, task, context, gate, sink, executor) = environment();

        finish_initialization(&mut dispatcher, &task, &context, &gate, &sink, &executor).await;

        let response = dispatcher
            .handle(
                request(
                    "tools/call",
                    Some(json!({
                        "name": "weather",
                        "arguments": {
                            "city": 123
                        }
                    })),
                    request_id(),
                ),
                &task,
                &context,
                &gate,
                &sink,
                &executor,
            )
            .await
            .unwrap();

        assert_eq!(executor.call_count(), 0);
        assert_eq!(response.result.unwrap()["isError"], true);
    }

    #[tokio::test]
    async fn unknown_method_returns_method_not_found() {
        let (mut dispatcher, task, context, gate, sink, executor) = environment();

        finish_initialization(&mut dispatcher, &task, &context, &gate, &sink, &executor).await;

        let response = dispatcher
            .handle(
                request("unknown/method", None, request_id()),
                &task,
                &context,
                &gate,
                &sink,
                &executor,
            )
            .await
            .unwrap();

        assert_eq!(response.error.unwrap().code, METHOD_NOT_FOUND);
    }

    #[tokio::test]
    async fn malformed_tool_call_parameters_return_invalid_params() {
        let (mut dispatcher, task, context, gate, sink, executor) = environment();

        finish_initialization(&mut dispatcher, &task, &context, &gate, &sink, &executor).await;

        let response = dispatcher
            .handle(
                request("tools/call", Some(json!([])), request_id()),
                &task,
                &context,
                &gate,
                &sink,
                &executor,
            )
            .await
            .unwrap();

        assert_eq!(response.error.unwrap().code, INVALID_PARAMS);
        assert_eq!(executor.call_count(), 0);
    }

    #[tokio::test]
    async fn empty_protocol_version_is_rejected() {
        let (mut dispatcher, task, context, gate, sink, executor) = environment();

        let response = dispatcher
            .handle(
                request(
                    "initialize",
                    Some(json!({
                        "protocolVersion": "",
                        "capabilities": {},
                        "clientInfo": {
                            "name": "dispatcher-test",
                            "version": "0.1.0"
                        }
                    })),
                    request_id(),
                ),
                &task,
                &context,
                &gate,
                &sink,
                &executor,
            )
            .await
            .unwrap();

        assert_eq!(response.error.unwrap().code, INVALID_PARAMS);
    }

    #[tokio::test]
    async fn omitted_tool_arguments_default_to_empty_object() {
        let (mut dispatcher, task, context, gate, sink, executor) = environment();

        finish_initialization(&mut dispatcher, &task, &context, &gate, &sink, &executor).await;

        let response = dispatcher
            .handle(
                request(
                    "tools/call",
                    Some(json!({
                        "name": "weather"
                    })),
                    request_id(),
                ),
                &task,
                &context,
                &gate,
                &sink,
                &executor,
            )
            .await
            .unwrap();

        // The request is structurally valid, but the weather schema requires
        // "city", so validation rejects it before execution.
        assert!(response.error.is_none());
        assert_eq!(response.result.unwrap()["isError"], true);
        assert_eq!(executor.call_count(), 0);
    }

    #[tokio::test]
    async fn second_initialize_request_is_rejected() {
        let (mut dispatcher, task, context, gate, sink, executor) = environment();

        initialize(&mut dispatcher, &task, &context, &gate, &sink, &executor).await;

        let response = initialize(&mut dispatcher, &task, &context, &gate, &sink, &executor).await;

        assert_eq!(response.error.unwrap().code, INVALID_REQUEST);
    }
}
