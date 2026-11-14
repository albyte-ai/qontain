//! `qontain stop`.

mod common;

use common::{Sandbox, ok, usage_error};

#[test]
fn stop_needs_an_agent() {
    let s = Sandbox::new();
    assert!(usage_error(s.cmd().arg("stop")).contains("<AGENT>"));
}

#[test]
fn stop_reports_the_agent_stopped_gracefully_or_forced() {
    let s = Sandbox::new();
    for args in [
        &["stop", "some-agent"][..],
        &["stop", "--force", "some-agent"],
        &["stop", "--timeout", "30", "some-agent"],
    ] {
        let stdout = ok(s.mock().args(args));
        assert_eq!(stdout, "Agent stopped: some-agent\n", "{args:?}");
    }
}
