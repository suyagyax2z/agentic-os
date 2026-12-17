//! Default-deny authorization policy for MCP tool access.

use std::collections::HashSet;
use std::io::Read;
use std::path::Path;

use serde::Deserialize;

/// Largest policy file that will be read.
const MAX_POLICY_FILE_BYTES: u64 = 64 * 1024;

/// Represents a task-to-tool permission.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize)]
#[serde(deny_unknown_fields)]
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

/// Errors from loading a policy file. Every one means: do not start.
#[derive(Debug)]
pub enum PolicyFileError {
    Io(std::io::Error),
    TooLarge,
    Parse(String),
    Empty,
    InvalidEntry,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    permissions: Vec<ToolPermission>,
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

    /// Parse a policy from JSON text, failing closed on any problem.
    pub fn from_json_str(text: &str) -> Result<Self, PolicyFileError> {
        let file: PolicyFile = serde_json::from_str(text)
            .map_err(|error| PolicyFileError::Parse(error.to_string()))?;

        if file.permissions.is_empty() {
            return Err(PolicyFileError::Empty);
        }

        if file
            .permissions
            .iter()
            .any(|p| p.task_id.trim().is_empty() || p.tool_name.trim().is_empty())
        {
            return Err(PolicyFileError::InvalidEntry);
        }

        Ok(Self::new(file.permissions))
    }

    /// Load a policy from a JSON file of at most 64 KiB.
    ///
    /// This checks content only, not who owns or can modify the file.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, PolicyFileError> {
        let file = std::fs::File::open(path).map_err(PolicyFileError::Io)?;
        let mut text = String::new();
        file.take(MAX_POLICY_FILE_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(PolicyFileError::Io)?;

        if text.len() as u64 > MAX_POLICY_FILE_BYTES {
            return Err(PolicyFileError::TooLarge);
        }

        Self::from_json_str(&text)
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

#[cfg(test)]
mod file_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(1);

    fn temp_file(contents: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "mcp-policy-test-{}-{}.json",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn loads_valid_policy() {
        let json = r#"{"permissions":[{"task_id":"t1","tool_name":"weather"}]}"#;
        let engine = PolicyEngine::from_json_str(json).unwrap();

        assert_eq!(engine.permission_count(), 1);
        assert!(engine.authorize("t1", "weather").is_ok());
        assert_eq!(engine.authorize("t1", "other"), Err(PolicyError::Denied));
    }

    #[test]
    fn loads_policy_from_file() {
        let path = temp_file(r#"{"permissions":[{"task_id":"t1","tool_name":"weather"}]}"#);
        let result = PolicyEngine::from_file(&path);
        std::fs::remove_file(&path).unwrap();

        assert!(result.is_ok());
    }

    #[test]
    fn missing_file_fails() {
        let result = PolicyEngine::from_file("/nonexistent/mcp-policy.json");
        assert!(matches!(result, Err(PolicyFileError::Io(_))));
    }

    #[test]
    fn malformed_json_fails() {
        let result = PolicyEngine::from_json_str("{not json");
        assert!(matches!(result, Err(PolicyFileError::Parse(_))));
    }

    #[test]
    fn unknown_field_fails() {
        let json = r#"{"permissions":[{"task_id":"t1","tool_nmae":"weather"}]}"#;
        assert!(matches!(
            PolicyEngine::from_json_str(json),
            Err(PolicyFileError::Parse(_))
        ));

        let json = r#"{"permissions":[],"extra":1}"#;
        assert!(matches!(
            PolicyEngine::from_json_str(json),
            Err(PolicyFileError::Parse(_))
        ));
    }

    #[test]
    fn empty_policy_fails() {
        let result = PolicyEngine::from_json_str(r#"{"permissions":[]}"#);
        assert!(matches!(result, Err(PolicyFileError::Empty)));
    }

    #[test]
    fn blank_entry_fails() {
        let json = r#"{"permissions":[{"task_id":" ","tool_name":"weather"}]}"#;
        assert!(matches!(
            PolicyEngine::from_json_str(json),
            Err(PolicyFileError::InvalidEntry)
        ));
    }

    #[test]
    fn oversized_file_fails() {
        let path = temp_file(&" ".repeat(70 * 1024));
        let result = PolicyEngine::from_file(&path);
        std::fs::remove_file(&path).unwrap();

        assert!(matches!(result, Err(PolicyFileError::TooLarge)));
    }
}
