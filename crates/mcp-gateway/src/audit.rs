//! Privacy-conscious audit event model for MCP tool calls.

use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

/// Authorization decision made by the MCP gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    Allow,
    Deny,
}

/// Lifecycle result of an MCP tool call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditResult {
    Validated,
    Rejected,
    Executed,
    ExecutionFailed,
}

/// Stable reason codes safe to include in audit records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditReason {
    Accepted,
    UnknownTool,
    PolicyDenied,
    InvalidArguments,
    ExecutionSucceeded,
    ExecutionError,
    ExecutorUnavailable,
    ExecutionTimedOut,
    InternalError,
}

/// An audit record for one MCP tool-call lifecycle event.
///
/// Deliberately excludes tool arguments, credentials, and secret values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp_unix_ms: u128,
    pub request_id: String,
    pub task_id: String,
    pub process_id: u32,
    pub user_id: u32,
    pub tool_name: String,
    pub decision: AuditDecision,
    pub result: AuditResult,
    pub reason: AuditReason,
}

impl AuditEvent {
    /// Create an audit event using the current Unix timestamp in milliseconds.
    #[allow(clippy::too_many_arguments)] // one argument per audit field
    pub fn new(
        request_id: impl Into<String>,
        task_id: impl Into<String>,
        process_id: u32,
        user_id: u32,
        tool_name: impl Into<String>,
        decision: AuditDecision,
        result: AuditResult,
        reason: AuditReason,
    ) -> Self {
        let timestamp_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();

        Self {
            timestamp_unix_ms,
            request_id: request_id.into(),
            task_id: task_id.into(),
            process_id,
            user_id,
            tool_name: tool_name.into(),
            decision,
            result,
            reason,
        }
    }
}

/// Interface for components that persist or forward audit events.
pub trait AuditSink: Send + Sync {
    fn record(&self, event: &AuditEvent) -> std::io::Result<()>;
}

/// Thread-safe JSON Lines audit sink.
///
/// The caller supplies the writer. Filesystem permissions and file
/// creation are the responsibility of the trusted gateway host.
pub struct JsonlAuditSink<W> {
    writer: std::sync::Mutex<W>,
}

impl<W> JsonlAuditSink<W> {
    pub fn new(writer: W) -> Self {
        Self {
            writer: std::sync::Mutex::new(writer),
        }
    }

    /// Recover the underlying writer after the sink is no longer in use.
    pub fn into_inner(self) -> std::io::Result<W> {
        self.writer
            .into_inner()
            .map_err(|_| std::io::Error::other("audit writer lock poisoned"))
    }
}

impl<W: std::io::Write + Send> AuditSink for JsonlAuditSink<W> {
    fn record(&self, event: &AuditEvent) -> std::io::Result<()> {
        let mut writer = self
            .writer
            .lock()
            .map_err(|_| std::io::Error::other("audit writer lock poisoned"))?;

        serde_json::to_writer(&mut *writer, event).map_err(std::io::Error::other)?;

        writer.write_all(b"\n")?;
        writer.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn creates_event_with_expected_fields() {
        let event = AuditEvent::new(
            "request-001",
            "task-001",
            1234,
            1000,
            "weather",
            AuditDecision::Allow,
            AuditResult::Validated,
            AuditReason::Accepted,
        );

        assert!(event.timestamp_unix_ms > 0);
        assert_eq!(event.request_id, "request-001");
        assert_eq!(event.task_id, "task-001");
        assert_eq!(event.process_id, 1234);
        assert_eq!(event.user_id, 1000);
        assert_eq!(event.tool_name, "weather");
        assert_eq!(event.decision, AuditDecision::Allow);
        assert_eq!(event.result, AuditResult::Validated);
        assert_eq!(event.reason, AuditReason::Accepted);
    }

    #[test]
    fn serializes_audit_event_without_sensitive_arguments() {
        let event = AuditEvent::new(
            "request-002",
            "task-001",
            1234,
            1000,
            "weather",
            AuditDecision::Deny,
            AuditResult::Rejected,
            AuditReason::PolicyDenied,
        );

        let serialized = serde_json::to_value(event).unwrap();

        assert_eq!(serialized["decision"], json!("deny"));
        assert_eq!(serialized["result"], json!("rejected"));
        assert_eq!(serialized["reason"], json!("policy_denied"));

        assert!(serialized.get("arguments").is_none());
        assert!(serialized.get("secret").is_none());
    }

    #[test]
    fn audit_event_round_trips_through_json() {
        let event = AuditEvent::new(
            "request-003",
            "task-002",
            5678,
            1000,
            "weather",
            AuditDecision::Deny,
            AuditResult::Rejected,
            AuditReason::InvalidArguments,
        );

        let serialized = serde_json::to_string(&event).unwrap();
        let restored: AuditEvent = serde_json::from_str(&serialized).unwrap();

        assert_eq!(event, restored);
    }

    #[test]
    fn supports_execution_success_audit_result() {
        let event = AuditEvent::new(
            "request-005",
            "task-001",
            1234,
            1000,
            "weather",
            AuditDecision::Allow,
            AuditResult::Executed,
            AuditReason::ExecutionSucceeded,
        );

        assert_eq!(event.result, AuditResult::Executed);
        assert_eq!(event.reason, AuditReason::ExecutionSucceeded);
    }

    #[test]
    fn supports_execution_failure_audit_result() {
        let event = AuditEvent::new(
            "request-006",
            "task-001",
            1234,
            1000,
            "weather",
            AuditDecision::Allow,
            AuditResult::ExecutionFailed,
            AuditReason::ExecutionError,
        );

        assert_eq!(event.result, AuditResult::ExecutionFailed);
        assert_eq!(event.reason, AuditReason::ExecutionError);
    }

    #[test]
    fn jsonl_sink_writes_one_json_event_per_line() {
        let sink = JsonlAuditSink::new(Vec::<u8>::new());

        let event = AuditEvent::new(
            "request-004",
            "task-001",
            1234,
            1000,
            "weather",
            AuditDecision::Allow,
            AuditResult::Validated,
            AuditReason::Accepted,
        );

        sink.record(&event).unwrap();

        let output = sink.into_inner().unwrap();
        let text = String::from_utf8(output).unwrap();

        assert!(text.ends_with('\n'));

        let restored: AuditEvent = serde_json::from_str(text.trim()).unwrap();

        assert_eq!(restored, event);
    }

    #[test]
    fn jsonl_sink_appends_multiple_events() {
        let sink = JsonlAuditSink::new(Vec::<u8>::new());

        for index in 0..2 {
            let event = AuditEvent::new(
                format!("request-{index}"),
                "task-001",
                1234,
                1000,
                "weather",
                AuditDecision::Allow,
                AuditResult::Validated,
                AuditReason::Accepted,
            );

            sink.record(&event).unwrap();
        }

        let output = sink.into_inner().unwrap();
        let text = String::from_utf8(output).unwrap();

        assert_eq!(text.lines().count(), 2);

        for line in text.lines() {
            let _: AuditEvent = serde_json::from_str(line).unwrap();
        }
    }
}
