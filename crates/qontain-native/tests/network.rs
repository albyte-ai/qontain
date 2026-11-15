//! Sandbox networking (`src/network.rs`) as reconcile uses it on a clean
//! host, which needs no privileges.

#![cfg(target_os = "linux")]

#[test]
fn cleaning_up_an_absent_veth_does_nothing() {
    assert!(!qontain_native::cleanup_orphaned_veth(&format!(
        "nonexistent-agent-{}",
        std::process::id()
    )));
}
