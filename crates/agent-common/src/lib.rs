//! Shared types and errors for Agentic OS.

use thiserror::Error;
pub mod config;
pub mod logging;

/// Errors that are safe to show to a client.
/// They carry no file paths or other internal details.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Error {
    #[error("permission denied")]
    PermissionDenied,
    #[error("not found")]
    NotFound,
    #[error("invalid request")]
    InvalidRequest,
    #[error("service unavailable")]
    Unavailable,
    #[error("internal error")]
    Internal,
}

/// Shorthand: `Result<T>` means "a T, or one of the errors above".
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_has_a_readable_message() {
        assert_eq!(Error::PermissionDenied.to_string(), "permission denied");
    }
}
