use std::process::Command;

/// The background process re-runs the agent and fails pulling its base
/// image; `run -d` must report that failure from its log, not just exit.
#[test]
fn detached_run_reports_an_agent_that_fails_during_startup() {
    let home = tempfile::tempdir().unwrap();
    let qontainfile = home.path().join("Qontainfile.yaml");
    std::fs::write(
        &qontainfile,
        "name: bg-fail\nversion: \"1\"\nruntime:\n  base: registry.invalid/none:1\n  isolation: container\nmodel: none\nentrypoint: agent.sh\n",
    )
    .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_qontain"))
        .env("HOME", home.path())
        .env_remove("QONTAIN_MOCK_RUNTIME")
        .args(["run", "-d", "--name", "bg-fail", "--file"])
        .arg(&qontainfile)
        .output()
        .unwrap();

    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("Starting agent in background: bg-fail"),
        "{stdout}"
    );
    assert!(stderr.contains("agent exited during startup"), "{stderr}");

    // The cause depends on the host (no root: the sandbox refuses; root:
    // the pull fails), but whatever the background process died of must be
    // relayed.
    let log = std::fs::read_to_string(home.path().join(".qontain/logs/run-bg-fail.log")).unwrap();
    let cause = log
        .lines()
        .rev()
        .find(|l| l.starts_with("Error:"))
        .unwrap_or_else(|| panic!("no error in the log:\n{log}"));
    assert!(stderr.contains(cause), "{cause:?} not relayed: {stderr}");
    assert!(
        !log.contains('\x1b'),
        "log files get no terminal colours:\n{log}"
    );
}
