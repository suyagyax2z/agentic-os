fn main() {
    agent_common::logging::init();
    tracing::info!(caller_uid = 1000, method = "Ping", "request handled");
}
