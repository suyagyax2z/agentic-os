//! Central validation and audit gate for MCP tool calls.

use serde_json::Value;

use crate::audit::{AuditDecision, AuditEvent, AuditReason, AuditResult, AuditSink};
use crate::executor::{ToolExecutionError, ToolExecutor};
use crate::policy::{PolicyEngine, PolicyError};
use crate::registry::{RegistryError, ToolInfo, ToolRegistry};

/// A task identity verified by trusted server-side code.
///
/// The transport layer must create this only after checking
/// peer credentials and resolving the registered task.
pub struct VerifiedTaskIdentity {
    task_id: String,
}

impl VerifiedTaskIdentity {
    pub(crate) fn task_id(&self) -> &str {
        &self.task_id
    }

    /// Create an identity from a trusted server-side registration.
    pub(crate) fn from_registered_task(task_id: impl Into<String>) -> Result<Self, PolicyError> {
        let task_id = task_id.into();

        if task_id.trim().is_empty() {
            return Err(PolicyError::InvalidTaskId);
        }

        Ok(Self { task_id })
    }
}

/// Trusted metadata obtained by the gateway transport.
///
/// The request ID must be generated or validated by trusted server-side
/// code. PID and UID must come from verified kernel peer credentials.
pub struct AuditContext {
    request_id: String,
    process_id: u32,
    user_id: u32,
}

impl AuditContext {
    /// Create audit metadata from trusted transport information.
    pub(crate) fn from_verified_peer(
        request_id: impl Into<String>,
        process_id: u32,
        user_id: u32,
    ) -> Self {
        Self {
            request_id: request_id.into(),
            process_id,
            user_id,
        }
    }

    /// Derive per-request audit metadata while retaining verified peer credentials.
    pub(crate) fn with_request_id(&self, request_id: impl Into<String>) -> Self {
        Self {
            request_id: request_id.into(),
            process_id: self.process_id,
            user_id: self.user_id,
        }
    }
}

/// Errors produced while validating or auditing a tool call.
#[derive(Debug, PartialEq, Eq)]
pub enum GateError {
    UnknownTool(String),
    Policy(PolicyError),
    InvalidArguments(Vec<String>),
    Registry(RegistryError),
    Execution(ToolExecutionError),
    AuditWrite(String),
}

/// Coordinates tool registration checks, authorization, schema validation,
/// and mandatory audit recording.
pub struct ToolCallGate {
    execution_timeout: std::time::Duration,
    registry: ToolRegistry,
    policy: PolicyEngine,
}

impl ToolCallGate {
    /// Create a gate using a tool registry and trusted policy configuration.
    pub fn new(registry: ToolRegistry, policy: PolicyEngine) -> Self {
        Self {
            registry,
            policy,
            execution_timeout: std::time::Duration::from_secs(60),
        }
    }

    /// Override how long a tool may run.
    pub fn with_execution_timeout(mut self, limit: std::time::Duration) -> Self {
        self.execution_timeout = limit;
        self
    }

    /// Return registered tool descriptions without exposing registry mutation.
    pub fn list_tools(&self) -> Vec<ToolInfo> {
        self.registry.list()
    }

    /// Validate and audit a tool call without executing it.
    ///
    /// The audit event is persisted before the validation result is returned.
    /// If audit recording fails, the call fails closed.
    pub fn validate_call_with_audit(
        &self,
        task: &VerifiedTaskIdentity,
        context: &AuditContext,
        tool_name: &str,
        arguments: &Value,
        audit_sink: &dyn AuditSink,
    ) -> Result<(), GateError> {
        let validation_result = self.validate_call_unlogged(task, tool_name, arguments);

        let (decision, result, reason) = match &validation_result {
            Ok(()) => (
                AuditDecision::Allow,
                AuditResult::Validated,
                AuditReason::Accepted,
            ),
            Err(GateError::UnknownTool(_)) => (
                AuditDecision::Deny,
                AuditResult::Rejected,
                AuditReason::UnknownTool,
            ),
            Err(GateError::Policy(_)) => (
                AuditDecision::Deny,
                AuditResult::Rejected,
                AuditReason::PolicyDenied,
            ),
            Err(GateError::InvalidArguments(_)) => (
                AuditDecision::Deny,
                AuditResult::Rejected,
                AuditReason::InvalidArguments,
            ),
            Err(GateError::Registry(_)) => (
                AuditDecision::Deny,
                AuditResult::Rejected,
                AuditReason::InternalError,
            ),
            Err(GateError::AuditWrite(_)) => {
                unreachable!("the internal validation stage cannot produce an audit-write error")
            }
            Err(GateError::Execution(_)) => {
                unreachable!("the validation stage cannot produce an execution error")
            }
        };

        let event = AuditEvent::new(
            context.request_id.clone(),
            task.task_id.clone(),
            context.process_id,
            context.user_id,
            tool_name,
            decision,
            result,
            reason,
        );

        audit_sink
            .record(&event)
            .map_err(|error| GateError::AuditWrite(error.to_string()))?;

        validation_result
    }

    /// Authorize, validate, audit, and execute a tool call.
    ///
    /// Execution cannot begin unless validation and its audit record succeed.
    /// The execution outcome is recorded separately after the handler returns.
    ///
    /// If the execution audit write fails, the tool may already have performed
    /// side effects. The gateway reports the audit failure but cannot roll
    /// those side effects back.
    pub async fn execute_call_with_audit(
        &self,
        task: &VerifiedTaskIdentity,
        context: &AuditContext,
        tool_name: &str,
        arguments: Value,
        audit_sink: &dyn AuditSink,
        executor: &dyn ToolExecutor,
    ) -> Result<Value, GateError> {
        self.validate_call_with_audit(task, context, tool_name, &arguments, audit_sink)?;

        let execution = executor.execute(tool_name, arguments);
        let execution_result = tokio::time::timeout(self.execution_timeout, execution)
            .await
            .unwrap_or(Err(ToolExecutionError::TimedOut));

        let (result, reason) = match &execution_result {
            Ok(_) => (AuditResult::Executed, AuditReason::ExecutionSucceeded),
            Err(ToolExecutionError::Unavailable) => (
                AuditResult::ExecutionFailed,
                AuditReason::ExecutorUnavailable,
            ),
            Err(ToolExecutionError::TimedOut) => {
                (AuditResult::ExecutionFailed, AuditReason::ExecutionTimedOut)
            }
            Err(ToolExecutionError::Failed) => {
                (AuditResult::ExecutionFailed, AuditReason::ExecutionError)
            }
        };

        let event = AuditEvent::new(
            context.request_id.clone(),
            task.task_id.clone(),
            context.process_id,
            context.user_id,
            tool_name,
            AuditDecision::Allow,
            result,
            reason,
        );

        audit_sink
            .record(&event)
            .map_err(|error| GateError::AuditWrite(error.to_string()))?;

        execution_result.map_err(GateError::Execution)
    }

    /// Internal validation without audit recording.
    ///
    /// Kept private so callers cannot bypass the audited public entry point.
    fn validate_call_unlogged(
        &self,
        task: &VerifiedTaskIdentity,
        tool_name: &str,
        arguments: &Value,
    ) -> Result<(), GateError> {
        if !self.registry.contains(tool_name) {
            return Err(GateError::UnknownTool(tool_name.to_string()));
        }

        self.policy
            .authorize(&task.task_id, tool_name)
            .map_err(GateError::Policy)?;

        self.registry
            .validate_arguments(tool_name, arguments)
            .map_err(|error| match error {
                RegistryError::UnknownTool(name) => GateError::UnknownTool(name),
                RegistryError::InvalidArguments(errors) => GateError::InvalidArguments(errors),
                other => GateError::Registry(other),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::JsonlAuditSink;
    use crate::policy::ToolPermission;
    use serde_json::{Value, json};
    use std::io::{self, Write};

    fn test_gate() -> ToolCallGate {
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
            task_id: "task-001".to_string(),
            tool_name: "weather".to_string(),
        }]);

        ToolCallGate::new(registry, policy)
    }

    fn verified_task(task_id: &str) -> VerifiedTaskIdentity {
        VerifiedTaskIdentity::from_registered_task(task_id).unwrap()
    }

    fn audit_context() -> AuditContext {
        AuditContext::from_verified_peer("request-001", 1234, 1000)
    }

    #[test]
    fn allows_authorized_call_with_valid_arguments() {
        let gate = test_gate();
        let task = verified_task("task-001");

        assert!(
            gate.validate_call_unlogged(&task, "weather", &json!({ "city": "Kathmandu" }))
                .is_ok()
        );
    }

    #[test]
    fn rejects_unregistered_tool() {
        let gate = test_gate();
        let task = verified_task("task-001");

        assert_eq!(
            gate.validate_call_unlogged(&task, "terminal", &json!({})),
            Err(GateError::UnknownTool("terminal".to_string()))
        );
    }

    #[test]
    fn rejects_unauthorized_task() {
        let gate = test_gate();
        let task = verified_task("task-002");

        assert_eq!(
            gate.validate_call_unlogged(&task, "weather", &json!({ "city": "Kathmandu" })),
            Err(GateError::Policy(PolicyError::Denied))
        );
    }

    #[test]
    fn checks_authorization_before_argument_validation() {
        let gate = test_gate();
        let task = verified_task("task-002");

        assert_eq!(
            gate.validate_call_unlogged(&task, "weather", &json!({ "city": 123 })),
            Err(GateError::Policy(PolicyError::Denied))
        );
    }

    #[test]
    fn rejects_invalid_arguments_for_authorized_task() {
        let gate = test_gate();
        let task = verified_task("task-001");

        assert!(matches!(
            gate.validate_call_unlogged(&task, "weather", &json!({ "city": 123 })),
            Err(GateError::InvalidArguments(_))
        ));
    }

    #[test]
    fn rejects_empty_verified_task_identity() {
        assert!(matches!(
            VerifiedTaskIdentity::from_registered_task(" "),
            Err(PolicyError::InvalidTaskId)
        ));
    }

    #[test]
    fn audits_successful_validation() {
        let gate = test_gate();
        let task = verified_task("task-001");
        let context = audit_context();
        let sink = JsonlAuditSink::new(Vec::<u8>::new());

        let result = gate.validate_call_with_audit(
            &task,
            &context,
            "weather",
            &json!({ "city": "Kathmandu" }),
            &sink,
        );

        assert!(result.is_ok());

        let output = sink.into_inner().unwrap();
        let text = String::from_utf8(output).unwrap();
        let event: AuditEvent = serde_json::from_str(text.trim()).unwrap();

        assert_eq!(event.request_id, "request-001");
        assert_eq!(event.task_id, "task-001");
        assert_eq!(event.process_id, 1234);
        assert_eq!(event.user_id, 1000);
        assert_eq!(event.decision, AuditDecision::Allow);
        assert_eq!(event.result, AuditResult::Validated);
        assert_eq!(event.reason, AuditReason::Accepted);
    }

    #[test]
    fn audits_rejected_unauthorized_call() {
        let gate = test_gate();
        let task = verified_task("task-002");
        let context = audit_context();
        let sink = JsonlAuditSink::new(Vec::<u8>::new());

        let result = gate.validate_call_with_audit(
            &task,
            &context,
            "weather",
            &json!({ "city": "Kathmandu" }),
            &sink,
        );

        assert_eq!(result, Err(GateError::Policy(PolicyError::Denied)));

        let output = sink.into_inner().unwrap();
        let text = String::from_utf8(output).unwrap();
        let event: AuditEvent = serde_json::from_str(text.trim()).unwrap();

        assert_eq!(event.decision, AuditDecision::Deny);
        assert_eq!(event.result, AuditResult::Rejected);
        assert_eq!(event.reason, AuditReason::PolicyDenied);
    }

    #[test]
    fn audits_invalid_arguments() {
        let gate = test_gate();
        let task = verified_task("task-001");
        let context = audit_context();
        let sink = JsonlAuditSink::new(Vec::<u8>::new());

        let result = gate.validate_call_with_audit(
            &task,
            &context,
            "weather",
            &json!({ "city": 123 }),
            &sink,
        );

        assert!(matches!(result, Err(GateError::InvalidArguments(_))));

        let output = sink.into_inner().unwrap();
        let text = String::from_utf8(output).unwrap();
        let event: AuditEvent = serde_json::from_str(text.trim()).unwrap();

        assert_eq!(event.decision, AuditDecision::Deny);
        assert_eq!(event.result, AuditResult::Rejected);
        assert_eq!(event.reason, AuditReason::InvalidArguments);
    }

    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("simulated audit storage failure"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("simulated audit storage failure"))
        }
    }

    #[test]
    fn fails_closed_when_audit_recording_fails() {
        let gate = test_gate();
        let task = verified_task("task-001");
        let context = audit_context();
        let sink = JsonlAuditSink::new(FailingWriter);

        let result = gate.validate_call_with_audit(
            &task,
            &context,
            "weather",
            &json!({ "city": "Kathmandu" }),
            &sink,
        );

        assert!(matches!(result, Err(GateError::AuditWrite(_))));
    }

    #[test]
    fn audit_event_does_not_contain_tool_arguments() {
        let gate = test_gate();
        let task = verified_task("task-001");
        let context = audit_context();
        let sink = JsonlAuditSink::new(Vec::<u8>::new());

        let result = gate.validate_call_with_audit(
            &task,
            &context,
            "weather",
            &json!({ "city": "Kathmandu", "secret": "do-not-log" }),
            &sink,
        );

        assert!(matches!(result, Err(GateError::InvalidArguments(_))));

        let output = sink.into_inner().unwrap();
        let text = String::from_utf8(output).unwrap();
        let event: Value = serde_json::from_str(text.trim()).unwrap();

        assert!(event.get("arguments").is_none());
        assert!(event.get("secret").is_none());
        assert!(text.find("do-not-log").is_none());
    }

    struct TestExecutor {
        calls: std::sync::atomic::AtomicUsize,
        result: Result<Value, ToolExecutionError>,
    }

    impl TestExecutor {
        fn new(result: Result<Value, ToolExecutionError>) -> Self {
            Self {
                calls: std::sync::atomic::AtomicUsize::new(0),
                result,
            }
        }

        fn call_count(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl ToolExecutor for TestExecutor {
        fn execute<'a>(
            &'a self,
            _tool_name: &'a str,
            _arguments: Value,
        ) -> crate::executor::ToolFuture<'a> {
            Box::pin(async move {
                self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.result.clone()
            })
        }
    }

    #[tokio::test]
    async fn executes_authorized_call_and_records_both_audit_events() {
        let gate = test_gate();
        let task = verified_task("task-001");
        let context = audit_context();
        let sink = JsonlAuditSink::new(Vec::<u8>::new());
        let executor = TestExecutor::new(Ok(json!({
            "temperature": 22
        })));

        let result = gate
            .execute_call_with_audit(
                &task,
                &context,
                "weather",
                json!({ "city": "Kathmandu" }),
                &sink,
                &executor,
            )
            .await;

        assert_eq!(result, Ok(json!({ "temperature": 22 })));
        assert_eq!(executor.call_count(), 1);

        let output = sink.into_inner().unwrap();
        let text = String::from_utf8(output).unwrap();
        let events: Vec<AuditEvent> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();

        assert_eq!(events.len(), 2);
        assert_eq!(events[0].result, AuditResult::Validated);
        assert_eq!(events[0].reason, AuditReason::Accepted);
        assert_eq!(events[1].result, AuditResult::Executed);
        assert_eq!(events[1].reason, AuditReason::ExecutionSucceeded);
        assert_eq!(events[1].decision, AuditDecision::Allow);
    }

    #[tokio::test]
    async fn records_execution_failure_without_exposing_internal_details() {
        let gate = test_gate();
        let task = verified_task("task-001");
        let context = audit_context();
        let sink = JsonlAuditSink::new(Vec::<u8>::new());
        let executor = TestExecutor::new(Err(ToolExecutionError::Failed));

        let result = gate
            .execute_call_with_audit(
                &task,
                &context,
                "weather",
                json!({ "city": "Kathmandu" }),
                &sink,
                &executor,
            )
            .await;

        assert!(matches!(
            result,
            Err(GateError::Execution(ToolExecutionError::Failed))
        ));
        assert_eq!(executor.call_count(), 1);

        let output = sink.into_inner().unwrap();
        let text = String::from_utf8(output).unwrap();
        let events: Vec<AuditEvent> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();

        assert_eq!(events.len(), 2);
        assert_eq!(events[1].result, AuditResult::ExecutionFailed);
        assert_eq!(events[1].reason, AuditReason::ExecutionError);
    }

    #[tokio::test]
    async fn never_executes_a_call_denied_by_policy() {
        let gate = test_gate();
        let task = verified_task("task-002");
        let context = audit_context();
        let sink = JsonlAuditSink::new(Vec::<u8>::new());
        let executor = TestExecutor::new(Ok(json!({ "unexpected": true })));

        let result = gate
            .execute_call_with_audit(
                &task,
                &context,
                "weather",
                json!({ "city": "Kathmandu" }),
                &sink,
                &executor,
            )
            .await;

        assert_eq!(result, Err(GateError::Policy(PolicyError::Denied)));
        assert_eq!(executor.call_count(), 0);

        let output = sink.into_inner().unwrap();
        let text = String::from_utf8(output).unwrap();
        let events: Vec<AuditEvent> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].decision, AuditDecision::Deny);
        assert_eq!(events[0].result, AuditResult::Rejected);
    }

    #[tokio::test]
    async fn never_executes_when_validation_audit_write_fails() {
        let gate = test_gate();
        let task = verified_task("task-001");
        let context = audit_context();
        let sink = JsonlAuditSink::new(FailingWriter);
        let executor = TestExecutor::new(Ok(json!({ "unexpected": true })));

        let result = gate
            .execute_call_with_audit(
                &task,
                &context,
                "weather",
                json!({ "city": "Kathmandu" }),
                &sink,
                &executor,
            )
            .await;

        assert!(matches!(result, Err(GateError::AuditWrite(_))));
        assert_eq!(executor.call_count(), 0);
    }

    struct FailSecondAuditRecord {
        records: std::sync::atomic::AtomicUsize,
    }

    impl AuditSink for FailSecondAuditRecord {
        fn record(&self, _event: &AuditEvent) -> io::Result<()> {
            let count = self
                .records
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);

            if count == 1 {
                return Err(io::Error::other("simulated execution audit failure"));
            }

            Ok(())
        }
    }

    #[tokio::test]
    async fn fails_when_execution_outcome_audit_write_fails() {
        let gate = test_gate();
        let task = verified_task("task-001");
        let context = audit_context();
        let sink = FailSecondAuditRecord {
            records: std::sync::atomic::AtomicUsize::new(0),
        };
        let executor = TestExecutor::new(Ok(json!({
            "temperature": 22
        })));

        let result = gate
            .execute_call_with_audit(
                &task,
                &context,
                "weather",
                json!({ "city": "Kathmandu" }),
                &sink,
                &executor,
            )
            .await;

        assert!(matches!(result, Err(GateError::AuditWrite(_))));

        // The tool ran before its outcome audit failed.
        // Its side effects cannot be assumed to have been rolled back.
        assert_eq!(executor.call_count(), 1);
    }

    #[tokio::test]
    async fn never_executes_when_arguments_fail_schema_validation() {
        let gate = test_gate();
        let task = verified_task("task-001");
        let context = audit_context();
        let sink = JsonlAuditSink::new(Vec::<u8>::new());
        let executor = TestExecutor::new(Ok(json!({
            "unexpected": true
        })));

        let result = gate
            .execute_call_with_audit(
                &task,
                &context,
                "weather",
                json!({ "city": 123 }),
                &sink,
                &executor,
            )
            .await;

        assert!(matches!(result, Err(GateError::InvalidArguments(_))));
        assert_eq!(executor.call_count(), 0);

        let output = sink.into_inner().unwrap();
        let text = String::from_utf8(output).unwrap();
        let events: Vec<AuditEvent> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].result, AuditResult::Rejected);
        assert_eq!(events[0].reason, AuditReason::InvalidArguments);
    }
}
