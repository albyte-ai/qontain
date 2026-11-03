use std::process::Command;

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
        .arg("bg-fail")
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
    assert!(home.path().join(".qontain/logs/run-bg-fail.log").exists());
}
