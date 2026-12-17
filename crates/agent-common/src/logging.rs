//! Logging setup shared by all Agentic OS programs.

use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

/// Logs to the systemd journal, or to the terminal if there is no journal.
/// Call this once, at the start of a program.
pub fn init() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let registry = tracing_subscriber::registry().with(filter);

    match tracing_journald::layer() {
        Ok(journal) => registry.with(journal.with_field_prefix(None)).init(),
        Err(_) => registry.with(tracing_subscriber::fmt::layer()).init(),
    }
}
