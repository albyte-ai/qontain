//! Process-wide run modes read from the environment.

/// `QONTAIN_MOCK_RUNTIME=1`: no sandboxes or brokers are started, for tests
/// and demos of the CLI's display paths.
pub fn mock_runtime() -> bool {
    std::env::var("QONTAIN_MOCK_RUNTIME").is_ok_and(|v| v == "1")
}

/// `QONTAIN_FORCE_SUPERVISOR=1`: spawn the detached compose supervisor
/// even in mock mode, so its lifecycle can be tested without sandboxes.
pub fn force_supervisor() -> bool {
    std::env::var("QONTAIN_FORCE_SUPERVISOR").is_ok_and(|v| v == "1")
}
