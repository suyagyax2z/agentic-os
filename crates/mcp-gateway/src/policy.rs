//! Default-deny authorization policy for MCP tool access.

use std::collections::HashSet;

/// Represents a task-to-tool permission.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ToolPermission {
    pub task_id: String,
    pub tool_name: String,
}

/// Authorization errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    InvalidTaskId,
    InvalidToolName,
    Denied,
}

/// Evaluates whether a task may invoke a registered tool.
///
/// Permissions must come from trusted gateway configuration.
/// They must never be supplied directly by an MCP client.
pub struct PolicyEngine {
    permissions: HashSet<ToolPermission>,
}

impl PolicyEngine {
    /// Create a policy engine from trusted permission entries.
    pub fn new(permissions: impl IntoIterator<Item = ToolPermission>) -> Self {
        Self {
            permissions: permissions.into_iter().collect(),
        }
    }

    /// Authorize a task to invoke a tool.
    ///
    /// Access is denied unless an exact task/tool permission exists.
    pub fn authorize(&self, task_id: &str, tool_name: &str) -> Result<(), PolicyError> {
        if task_id.trim().is_empty() {
            return Err(PolicyError::InvalidTaskId);
        }

        if tool_name.trim().is_empty() {
            return Err(PolicyError::InvalidToolName);
        }

        let permission = ToolPermission {
            task_id: task_id.to_string(),
            tool_name: tool_name.to_string(),
        };

        if self.permissions.contains(&permission) {
            Ok(())
        } else {
            Err(PolicyError::Denied)
        }
    }

    /// Return the number of configured permissions.
    pub fn permission_count(&self) -> usize {
        self.permissions.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_policy() -> PolicyEngine {
        PolicyEngine::new([
            ToolPermission {
                task_id: "task-001".to_string(),
                tool_name: "weather".to_string(),
            },
            ToolPermission {
                task_id: "task-001".to_string(),
                tool_name: "calendar".to_string(),
            },
        ])
    }

    #[test]
    fn allows_explicitly_permitted_tool() {
        let policy = test_policy();

        assert!(policy.authorize("task-001", "weather").is_ok());
    }

    #[test]
    fn denies_unlisted_tool() {
        let policy = test_policy();

        assert_eq!(
            policy.authorize("task-001", "terminal"),
            Err(PolicyError::Denied)
        );
    }

    #[test]
    fn denies_tool_for_different_task() {
        let policy = test_policy();

        assert_eq!(
            policy.authorize("task-002", "weather"),
            Err(PolicyError::Denied)
        );
    }

    #[test]
    fn denies_unknown_task() {
        let policy = test_policy();

        assert_eq!(
            policy.authorize("unknown-task", "weather"),
            Err(PolicyError::Denied)
        );
    }

    #[test]
    fn rejects_empty_task_id() {
        let policy = test_policy();

        assert_eq!(
            policy.authorize("", "weather"),
            Err(PolicyError::InvalidTaskId)
        );
    }

    #[test]
    fn rejects_empty_tool_name() {
        let policy = test_policy();

        assert_eq!(
            policy.authorize("task-001", ""),
            Err(PolicyError::InvalidToolName)
        );
    }

    #[test]
    fn reports_permission_count() {
        let policy = test_policy();

        assert_eq!(policy.permission_count(), 2);
    }

    #[test]
    fn empty_policy_denies_everything() {
        let policy = PolicyEngine::new([]);

        assert_eq!(
            policy.authorize("task-001", "weather"),
            Err(PolicyError::Denied)
        );
    }
}
