//! `qontain kill-all`: the host-wide kill switch.

mod common;

use common::{Sandbox, fails, ok};
use std::process::{Command, Stdio};

/// A pid no process has: above the kernel's pid limit.
const DEAD_PID: u32 = 99_999_999;

#[test]
fn with_nothing_recorded_there_is_nothing_to_kill() {
    let s = Sandbox::new();
    assert!(ok(s.cmd().args(["kill-all", "--yes"])).contains("Nothing to kill"));
}

#[test]
fn without_a_terminal_kill_all_needs_yes_and_stops_nothing() {
    let s = Sandbox::new();
    let state = s.register_agent("ghost", 0, "0");
    let stderr = fails(s.cmd().arg("kill-all").stdin(Stdio::null()));
    assert!(stderr.contains("pass -y"), "{stderr}");
    assert!(
        std::fs::read_to_string(&state).unwrap().contains("ghost"),
        "nothing stopped without consent"
    );
}

#[test]
fn the_record_of_a_supervisor_that_is_gone_is_removed() {
    let s = Sandbox::new();
    s.register_supervisor(DEAD_PID);
    ok(s.cmd().args(["kill-all", "--yes"]));
    assert_eq!(s.count_files("supervisors"), 0);
}

#[test]
fn a_supervisor_that_ignores_sigterm_is_sigkilled() {
    let s = Sandbox::new();
    let mut stubborn = Command::new("sh")
        .args(["-c", "trap '' TERM; while :; do sleep 0.1; done"])
        .spawn()
        .unwrap();
    s.register_supervisor(stubborn.id());
    let reaper = std::thread::spawn(move || stubborn.wait());

    let stdout = ok(s.cmd().args(["kill-all", "-y", "--timeout", "1"]));
    assert!(stdout.contains("1 with SIGKILL"), "{stdout}");
    let status = reaper.join().unwrap().unwrap();
    assert!(!status.success());
    assert_eq!(s.count_files("supervisors"), 0);
}
