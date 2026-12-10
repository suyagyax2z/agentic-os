//! Trusted task registration and peer-credential resolution.

use std::collections::HashMap;

/// Credentials recorded by trusted server-side task registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskRegistration {
    task_id: String,
    process_id: u32,
    user_id: u32,
    group_id: u32,
}

impl TaskRegistration {
    /// Creates a registration from trusted server-side information.
    pub fn new(
        task_id: impl Into<String>,
        process_id: u32,
        user_id: u32,
        group_id: u32,
    ) -> Result<Self, TaskRegistryError> {
        let task_id = task_id.into();

        if task_id.trim().is_empty() {
            return Err(TaskRegistryError::InvalidTaskId);
        }

        if process_id == 0 {
            return Err(TaskRegistryError::InvalidProcessId);
        }

        Ok(Self {
            task_id,
            process_id,
            user_id,
            group_id,
        })
    }

    pub fn task_id(&self) -> &str {
        &self.task_id
    }
}

/// Errors from trusted task registration and lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskRegistryError {
    InvalidTaskId,
    InvalidProcessId,
    DuplicateTask(String),
    UnknownPeer,
}

/// Resolves kernel peer credentials against trusted task registrations.
#[derive(Debug, Default)]
pub struct TaskRegistry {
    registrations: HashMap<String, TaskRegistration>,
}

impl TaskRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a task supplied by trusted server-side code.
    pub fn register(&mut self, registration: TaskRegistration) -> Result<(), TaskRegistryError> {
        let task_id = registration.task_id.clone();

        if self.registrations.contains_key(&task_id) {
            return Err(TaskRegistryError::DuplicateTask(task_id));
        }

        self.registrations.insert(task_id, registration);
        Ok(())
    }

    /// Resolves a peer only when all credentials match a registration.
    ///
    /// The credentials must come from the operating system's Unix socket
    /// peer-credential API, never from client-provided request parameters.
    pub fn resolve_peer(
        &self,
        process_id: Option<u32>,
        user_id: u32,
        group_id: u32,
    ) -> Result<&TaskRegistration, TaskRegistryError> {
        let process_id = process_id.ok_or(TaskRegistryError::UnknownPeer)?;

        self.registrations
            .values()
            .find(|registration| {
                registration.process_id == process_id
                    && registration.user_id == user_id
                    && registration.group_id == group_id
            })
            .ok_or(TaskRegistryError::UnknownPeer)
    }

    pub fn len(&self) -> usize {
        self.registrations.len()
    }

    pub fn is_empty(&self) -> bool {
        self.registrations.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registration() -> TaskRegistration {
        TaskRegistration::new("task-001", 1234, 1000, 1000).unwrap()
    }

    #[test]
    fn registers_trusted_task() {
        let mut registry = TaskRegistry::new();

        registry.register(registration()).unwrap();

        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn rejects_empty_task_id() {
        let result = TaskRegistration::new("  ", 1234, 1000, 1000);

        assert_eq!(result, Err(TaskRegistryError::InvalidTaskId));
    }

    #[test]
    fn rejects_zero_process_id() {
        let result = TaskRegistration::new("task-001", 0, 1000, 1000);

        assert_eq!(result, Err(TaskRegistryError::InvalidProcessId));
    }

    #[test]
    fn rejects_duplicate_task_id() {
        let mut registry = TaskRegistry::new();

        registry.register(registration()).unwrap();

        let result = registry.register(registration());

        assert_eq!(
            result,
            Err(TaskRegistryError::DuplicateTask("task-001".to_owned()))
        );
    }

    #[test]
    fn resolves_matching_peer_credentials() {
        let mut registry = TaskRegistry::new();
        registry.register(registration()).unwrap();

        let resolved = registry.resolve_peer(Some(1234), 1000, 1000).unwrap();

        assert_eq!(resolved.task_id(), "task-001");
    }

    #[test]
    fn rejects_mismatched_process_id() {
        let mut registry = TaskRegistry::new();
        registry.register(registration()).unwrap();

        let result = registry.resolve_peer(Some(9999), 1000, 1000);

        assert_eq!(result, Err(TaskRegistryError::UnknownPeer));
    }

    #[test]
    fn rejects_mismatched_user_id() {
        let mut registry = TaskRegistry::new();
        registry.register(registration()).unwrap();

        let result = registry.resolve_peer(Some(1234), 2000, 1000);

        assert_eq!(result, Err(TaskRegistryError::UnknownPeer));
    }

    #[test]
    fn rejects_mismatched_group_id() {
        let mut registry = TaskRegistry::new();
        registry.register(registration()).unwrap();

        let result = registry.resolve_peer(Some(1234), 1000, 2000);

        assert_eq!(result, Err(TaskRegistryError::UnknownPeer));
    }

    #[test]
    fn rejects_missing_process_id() {
        let mut registry = TaskRegistry::new();
        registry.register(registration()).unwrap();

        let result = registry.resolve_peer(None, 1000, 1000);

        assert_eq!(result, Err(TaskRegistryError::UnknownPeer));
    }
}
