//! Trusted asynchronous interface for executing registered MCP tools.

use serde_json::Value;
use std::future::Future;
use std::pin::Pin;

/// A future returned by a tool executor.
pub type ToolFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Value, ToolExecutionError>> + Send + 'a>>;

/// Safe execution error categories.
///
/// Internal error details are deliberately not exposed to MCP clients
/// or included in audit records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolExecutionError {
    /// The requested tool has no available execution handler.
    Unavailable,

    /// The execution handler failed.
    Failed,

    /// The execution handler did not finish in time.
    TimedOut,
}

/// Executes tools after the gateway has authorized and validated the call.
///
/// Implementations must be supplied by trusted gateway host code.
/// They must not be exposed directly to untrusted MCP clients.
pub trait ToolExecutor: Send + Sync {
    /// Execute a tool using its name and validated JSON arguments.
    fn execute<'a>(&'a self, tool_name: &'a str, arguments: Value) -> ToolFuture<'a>;
}
