//! MCP gateway for controlled, policy-checked tool access.
//!
//! Implements JSON-RPC types, framing, peer verification, tool registration,
//! default-deny authorization, schema validation, auditing and a connection
//! server. See ADR-0022 for the transport profile and known limitations.

pub mod audit;
pub mod dispatcher;
pub mod executor;
pub mod frame;
pub mod gate;
pub mod policy;
pub mod registry;
pub mod schema;
pub mod server;
pub mod socket;
pub mod task;
pub mod transport;

use serde::{Deserialize, Serialize};
use serde_json::{Number, Value};

/// JSON-RPC protocol version supported by this gateway.
pub const JSONRPC_VERSION: &str = "2.0";

/// Standard JSON-RPC error codes.
pub const PARSE_ERROR: i32 = -32700;
pub const INVALID_REQUEST: i32 = -32600;
pub const METHOD_NOT_FOUND: i32 = -32601;
pub const INVALID_PARAMS: i32 = -32602;
pub const INTERNAL_ERROR: i32 = -32603;

/// JSON-RPC request identifier.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RpcId {
    String(String),
    Number(Number),
}

/// JSON-RPC request or notification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcRequest {
    pub jsonrpc: String,
    pub method: String,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,

    /// Notifications do not contain an ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<RpcId>,
}

impl RpcRequest {
    /// Checks the basic JSON-RPC request envelope.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.jsonrpc != JSONRPC_VERSION {
            return Err("Unsupported JSON-RPC version");
        }

        if self.method.trim().is_empty() {
            return Err("Method must not be empty");
        }

        Ok(())
    }

    /// Returns true when this request is a notification.
    pub fn is_notification(&self) -> bool {
        self.id.is_none()
    }
}

/// Structured JSON-RPC error object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcError {
    pub code: i32,
    pub message: String,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl RpcError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }
}

/// JSON-RPC response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcResponse {
    pub jsonrpc: String,

    /// The request ID. None serializes as JSON null.
    pub id: Option<RpcId>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl RpcResponse {
    /// Creates a successful response.
    pub fn success(id: Option<RpcId>, result: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Creates an error response.
    pub fn failure(id: Option<RpcId>, error: RpcError) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            result: None,
            error: Some(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_string_request_id() {
        let request: RpcRequest = serde_json::from_value(json!({
            "jsonrpc": "2.0",
            "method": "tools/list",
            "id": "request-1"
        }))
        .unwrap();

        assert_eq!(request.id, Some(RpcId::String("request-1".into())));
        assert_eq!(request.method, "tools/list");
        assert!(request.validate().is_ok());
    }

    #[test]
    fn parses_numeric_request_id() {
        let request: RpcRequest = serde_json::from_value(json!({
            "jsonrpc": "2.0",
            "method": "initialize",
            "id": 42
        }))
        .unwrap();

        assert_eq!(request.id, Some(RpcId::Number(Number::from(42))));
    }

    #[test]
    fn recognizes_notification_without_id() {
        let request: RpcRequest = serde_json::from_value(json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }))
        .unwrap();

        assert!(request.is_notification());
    }

    #[test]
    fn rejects_unsupported_jsonrpc_version() {
        let request = RpcRequest {
            jsonrpc: "1.0".into(),
            method: "initialize".into(),
            params: None,
            id: Some(RpcId::Number(Number::from(1))),
        };

        assert_eq!(request.validate(), Err("Unsupported JSON-RPC version"));
    }

    #[test]
    fn rejects_empty_method() {
        let request = RpcRequest {
            jsonrpc: JSONRPC_VERSION.into(),
            method: "  ".into(),
            params: None,
            id: None,
        };

        assert_eq!(request.validate(), Err("Method must not be empty"));
    }

    #[test]
    fn serializes_success_response() {
        let response =
            RpcResponse::success(Some(RpcId::Number(Number::from(1))), json!({"tools": []}));

        let serialized = serde_json::to_value(response).unwrap();

        assert_eq!(serialized["jsonrpc"], "2.0");
        assert_eq!(serialized["id"], 1);
        assert_eq!(serialized["result"]["tools"], json!([]));
        assert!(serialized.get("error").is_none());
    }

    #[test]
    fn serializes_error_response() {
        let response = RpcResponse::failure(
            Some(RpcId::String("request-2".into())),
            RpcError::new(METHOD_NOT_FOUND, "Method not found"),
        );

        let serialized = serde_json::to_value(response).unwrap();

        assert_eq!(serialized["jsonrpc"], "2.0");
        assert_eq!(serialized["id"], "request-2");
        assert_eq!(serialized["error"]["code"], METHOD_NOT_FOUND);
        assert_eq!(serialized["error"]["message"], "Method not found");
        assert!(serialized.get("result").is_none());
    }

    #[test]
    fn notification_does_not_serialize_id() {
        let request = RpcRequest {
            jsonrpc: JSONRPC_VERSION.into(),
            method: "notifications/initialized".into(),
            params: None,
            id: None,
        };

        let serialized = serde_json::to_value(request).unwrap();

        assert!(serialized.get("id").is_none());
    }
}
