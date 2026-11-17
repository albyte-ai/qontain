//! `qontain kill-all`: the host-wide kill switch.

mod common;

use common::{Sandbox, fails, ok, run};
use std::process::{Command, Stdio};

/// A pid no process has: above the kernel's pid limit.
const DEAD_PID: u32 = 99_999_999;
/// A process that runs as root, which an unprivileged test may not signal.
const INIT_PID: u32 = 1;
/// A docker agent is recorded with no host pid.
const DOCKER_AGENT_PID: u32 = 0;
/// Where no docker daemon listens.
const NO_DOCKER_DAEMON: &str = "unix:///nonexistent/docker.sock";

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

#[test]
fn a_supervisor_that_exits_on_sigterm_is_counted_as_stopped() {
    let s = Sandbox::new();
    let mut polite = Command::new("sleep").arg("30").spawn().unwrap();
    s.register_supervisor(polite.id());
    let reaper = std::thread::spawn(move || polite.wait());

    let stdout = ok(s.cmd().args(["kill-all", "-y"]));
    assert!(
        stdout.contains("Stopped 1 supervisor(s) (0 with SIGKILL)"),
        "{stdout}"
    );
    reaper.join().unwrap().unwrap();
    assert_eq!(s.count_files("supervisors"), 0);
}

#[test]
fn agents_kill_all_cannot_stop_are_reported_and_kept_on_record() {
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let s = Sandbox::new();
    let state = s.register_agents(
        &[
            ("gone", DEAD_PID),
            ("init", INIT_PID),
            ("docker", DOCKER_AGENT_PID),
        ],
        "0",
    );

    let (out, stdout, stderr) = run(s.cmd().env("DOCKER_HOST", NO_DOCKER_DAEMON).args([
        "kill-all",
        "-y",
        "--timeout",
        "1",
    ]));
    assert_eq!(out.status.code(), Some(1), "{stdout}\n{stderr}");
    assert!(stdout.contains("and 1 agent(s)"), "{stdout}");
    assert!(stderr.contains("still running: agent init"), "{stderr}");
    assert!(stderr.contains("still running: agent docker"), "{stderr}");
    let recorded = std::fs::read_to_string(state).unwrap();
    assert!(!recorded.contains("id-gone"), "{recorded}");
    assert!(recorded.contains("id-init"), "{recorded}");
    assert!(recorded.contains("id-docker"), "{recorded}");
}
