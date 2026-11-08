//! CLI tests for `qontain events`. Each test uses its own HOME so the
//! event logs are isolated from the real ~/.qontain and from each other.

use std::process::Command;

fn qontain_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_qontain"))
}

/// Write a small event log under the given HOME for run `run_id`.
fn seed_events(home: &std::path::Path, run_id: &str) {
    let dir = home.join(".qontain").join("events");
    std::fs::create_dir_all(&dir).unwrap();
    let lines = [
        r#"{"seq":0,"ts_ms":1000,"kind":"egress","agent":"researcher","detail":{"host":"api.anthropic.com","status":200,"prompt_tokens":600,"completion_tokens":400,"cost_usd":0.0078,"response_body":"{}"}}"#,
        r#"{"seq":1,"ts_ms":1500,"kind":"tool_call","agent":"coder","detail":{"tool":"web-search","outcome":"ok"}}"#,
        r#"{"seq":2,"ts_ms":2000,"kind":"egress_denied","agent":"rogue","detail":{"host":"evil.example.com","reason":"not_in_allowlist"}}"#,
        r#"{"seq":3,"ts_ms":2500,"kind":"channel_message","agent":"researcher","detail":{"channel":"findings","to_agent":"coder","bytes":42,"status":200}}"#,
    ];
    std::fs::write(dir.join(format!("{}.jsonl", run_id)), lines.join("\n")).unwrap();
}

#[test]
fn events_shows_run_table() {
    let home = tempfile::tempdir().unwrap();
    seed_events(home.path(), "run-abc");

    let output = qontain_bin()
        .env("HOME", home.path())
        .args(["events", "run-abc"])
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("Run: run-abc (4 events)"));
    assert!(stdout.contains("egress"));
    assert!(stdout.contains("api.anthropic.com"));
    assert!(stdout.contains("web-search -> ok"));
    assert!(stdout.contains("not_in_allowlist"));
    assert!(stdout.contains("findings -> coder (42 bytes)"));
}

#[test]
fn events_defaults_to_most_recent_run() {
    let home = tempfile::tempdir().unwrap();
    seed_events(home.path(), "run-only");

    let output = qontain_bin()
        .env("HOME", home.path())
        .args(["events"])
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(stdout.contains("Run: run-only"));
}

#[test]
fn events_list_shows_runs() {
    let home = tempfile::tempdir().unwrap();
    seed_events(home.path(), "run-one");
    seed_events(home.path(), "run-two");

    let output = qontain_bin()
        .env("HOME", home.path())
        .args(["events", "--list"])
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(stdout.contains("run-one"));
    assert!(stdout.contains("run-two"));
}

#[test]
fn events_list_empty_prints_placeholder() {
    let home = tempfile::tempdir().unwrap();

    let output = qontain_bin()
        .env("HOME", home.path())
        .args(["events", "--list"])
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(stdout.contains("(no recorded runs)"));
}

#[test]
fn events_filter_by_agent() {
    let home = tempfile::tempdir().unwrap();
    seed_events(home.path(), "run-f");

    let output = qontain_bin()
        .env("HOME", home.path())
        .args(["events", "run-f", "--agent", "coder"])
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(stdout.contains("(1 events)"));
    assert!(stdout.contains("web-search"));
    assert!(!stdout.contains("api.anthropic.com"));
}

#[test]
fn events_filter_by_kind() {
    let home = tempfile::tempdir().unwrap();
    seed_events(home.path(), "run-k");

    let output = qontain_bin()
        .env("HOME", home.path())
        .args(["events", "run-k", "--kind", "egress_denied"])
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(stdout.contains("(1 events)"));
    assert!(stdout.contains("rogue"));
}

#[test]
fn events_json_outputs_raw_lines() {
    let home = tempfile::tempdir().unwrap();
    seed_events(home.path(), "run-j");

    let output = qontain_bin()
        .env("HOME", home.path())
        .args(["events", "run-j", "--json"])
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    // Every line must be valid JSON
    let lines: Vec<_> = stdout.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 4);
    for line in lines {
        serde_json::from_str::<serde_json::Value>(line).unwrap();
    }
}

#[test]
fn events_unknown_run_errors() {
    let home = tempfile::tempdir().unwrap();

    let output = qontain_bin()
        .env("HOME", home.path())
        .args(["events", "run-nope"])
        .output()
        .unwrap();

    assert!(!output.status.success());
}

#[test]
fn events_no_runs_at_all_errors() {
    let home = tempfile::tempdir().unwrap();

    let output = qontain_bin()
        .env("HOME", home.path())
        .args(["events"])
        .output()
        .unwrap();

    assert!(!output.status.success());
}

#[test]
fn compose_replay_missing_run_errors() {
    let home = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("compose.yaml"),
        "agents:\n  a:\n    image: a:latest\n",
    )
    .unwrap();

    let output = qontain_bin()
        .env("HOME", home.path())
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .args(["compose", "replay", "run-missing", "--file", "compose.yaml"])
        .current_dir(dir.path())
        .output()
        .unwrap();

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("No event log"), "stderr: {stderr}");
}

#[test]
fn events_list_json_is_machine_readable() {
    let home = tempfile::tempdir().unwrap();
    seed_events(home.path(), "run-one");
    let output = qontain_bin()
        .env("HOME", home.path())
        .args(["events", "--list", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let runs: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(runs, serde_json::json!([{"run_id": "run-one"}]));
}

#[test]
fn events_kind_must_be_a_known_kind() {
    let home = tempfile::tempdir().unwrap();
    seed_events(home.path(), "run-k2");
    let output = qontain_bin()
        .env("HOME", home.path())
        .args(["events", "run-k2", "--kind", "egres"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("egress_denied"),
        "lists the valid kinds: {stderr}"
    );
}

#[test]
fn events_escape_terminal_control_characters() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".qontain").join("events");
    std::fs::create_dir_all(&dir).unwrap();
    // An agent controls its name in some paths, the hosts it asks for and
    // the tool names it sends: all are printed.
    std::fs::write(
        dir.join("run-esc.jsonl"),
        concat!(
            r#"{"seq":0,"ts_ms":1,"kind":"egress_denied","agent":"evil\u001b]0;pwned\u0007","detail":{"host":"x\u001b[2J.com","reason":"r\rfake"}}"#,
            "\n",
            r#"{"seq":1,"ts_ms":2,"kind":"tool_call\u001b[31m","agent":"a","detail":{"tool":"t\u202egnp.exe","outcome":"ok"}}"#,
        ),
    )
    .unwrap();
    let output = qontain_bin()
        .env("HOME", home.path())
        .args(["events", "run-esc"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    for raw in ['\x1b', '\x07', '\r', '\u{202e}'] {
        assert!(!stdout.contains(raw), "{raw:?} printed raw: {stdout:?}");
    }
    assert!(stdout.contains("x\\u{1b}[2J.com"), "{stdout}");
    assert!(stdout.contains("evil\\u{1b}]0;pwned\\u{7}"), "{stdout}");
}

#[test]
fn compose_supervise_exits_when_no_agents_alive_and_cleans_state() {
    // In mock mode no agents actually run, so the supervisor's liveness
    // poll finds nothing alive and it exits on its own — covering the
    // supervise loop, state write, and cleanup path end-to-end.
    let home = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("compose.yaml"),
        "agents:\n  solo:\n    image: solo:latest\n",
    )
    .unwrap();

    let output = qontain_bin()
        .env("HOME", home.path())
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .args(["compose", "supervise", "--file", "compose.yaml"])
        .current_dir(dir.path())
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("Supervisor running"));
    assert!(stdout.contains("All agents have exited; supervisor exiting"));

    // Supervisor state was cleaned up on exit
    let sup_dir = home.path().join(".qontain").join("supervisors");
    let remaining = std::fs::read_dir(&sup_dir).map(|d| d.count()).unwrap_or(0);
    assert_eq!(remaining, 0);
}

#[test]
fn compose_down_without_supervisor_still_works() {
    let home = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("compose.yaml"),
        "agents:\n  solo:\n    image: solo:latest\n",
    )
    .unwrap();

    let output = qontain_bin()
        .env("HOME", home.path())
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .args(["compose", "down", "--file", "compose.yaml"])
        .current_dir(dir.path())
        .output()
        .unwrap();

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("All agents stopped"));
}

#[test]
fn compose_up_detach_spawns_supervisor_end_to_end() {
    // Force the supervisor spawn path in mock mode. The supervisor child
    // starts, writes its state file, finds no live agents (mock), exits,
    // and removes the state file. We watch that full lifecycle.
    let home = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("compose.yaml"),
        "agents:\n  solo:\n    image: solo:latest\n",
    )
    .unwrap();

    let output = qontain_bin()
        .env("HOME", home.path())
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .env("QONTAIN_FORCE_SUPERVISOR", "1")
        .args(["compose", "up", "--detach", "--file", "compose.yaml"])
        .current_dir(dir.path())
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("Supervisor started in background (pid"));
    assert!(stdout.contains("All agents started in background"));

    // The supervisor writes its log under this HOME
    let log_dir = home.path().join(".qontain").join("logs");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut saw_log = false;
    while std::time::Instant::now() < deadline {
        if let Ok(entries) = std::fs::read_dir(&log_dir) {
            for entry in entries.flatten() {
                let content = std::fs::read_to_string(entry.path()).unwrap_or_default();
                if content.contains("Supervisor running") {
                    saw_log = true;
                    break;
                }
            }
        }
        if saw_log {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    assert!(saw_log, "supervisor log never appeared");

    // Eventually the supervisor exits (no live agents in mock mode) and
    // cleans up its state file.
    let sup_dir = home.path().join(".qontain").join("supervisors");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        let remaining = std::fs::read_dir(&sup_dir).map(|d| d.count()).unwrap_or(0);
        if remaining == 0 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "supervisor state file never cleaned up"
        );
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
}

#[test]
fn top_renders_usage_table_with_budget_remaining() {
    let home = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();

    // Seed usage for one agent
    let usage_dir = home.path().join(".qontain");
    std::fs::create_dir_all(&usage_dir).unwrap();
    std::fs::write(
        usage_dir.join("usage.json"),
        r#"{"agents":{"researcher":{"prompt_tokens":600,"completion_tokens":400,"cost_usd":0.25,"requests":3,"bytes_in":1000,"bytes_out":500,"tool_calls":4}}}"#,
    )
    .unwrap();

    std::fs::write(
        dir.path().join("qontain-compose.yaml"),
        r#"
agents:
  researcher:
    image: researcher:latest
    budget:
      max_tokens: 5000
      max_cost_usd: 1.00
      max_tool_calls: 10
  coder:
    image: coder:latest
"#,
    )
    .unwrap();

    let output = qontain_bin()
        .env("HOME", home.path())
        .args(["top"])
        .current_dir(dir.path())
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    // researcher: 1000 tokens used of 5000 -> 4000tok left; $0.75 left; 6tc left
    assert!(stdout.contains("researcher"), "stdout: {stdout}");
    assert!(stdout.contains("4000tok"), "stdout: {stdout}");
    assert!(stdout.contains("$0.75"), "stdout: {stdout}");
    assert!(stdout.contains("6tc"), "stdout: {stdout}");
    // coder has no budget -> unlimited, zero usage
    assert!(stdout.contains("coder"));
    assert!(stdout.contains("unlimited"));
}

#[test]
fn top_with_an_explicit_missing_compose_file_errors() {
    let home = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();

    let output = qontain_bin()
        .env("HOME", home.path())
        .args(["top", "--file", "nonexistent.yaml"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(!output.status.success());

    let output = qontain_bin()
        .env("HOME", home.path())
        .arg("top")
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("(no agents)"));
}

#[test]
fn compose_up_detach_reports_a_supervisor_that_fails_to_start() {
    let home = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    // A local image whose embedded spec is not a spec: the supervisor
    // fails building the agent, after this process has handed off.
    let store =
        qontain_oci::AgentImageStore::new(&home.path().join(".qontain/agent-images")).unwrap();
    store.build("broken:1", b"{}", dir.path()).unwrap();
    std::fs::write(
        dir.path().join("compose.yaml"),
        "agents:\n  solo:\n    image: broken:1\n",
    )
    .unwrap();

    let output = qontain_bin()
        .env("HOME", home.path())
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .env("QONTAIN_FORCE_SUPERVISOR", "1")
        .args(["compose", "up", "-d", "--file", "compose.yaml"])
        .current_dir(dir.path())
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stdout}");
    assert!(!stdout.contains("All agents started"), "{stdout}");
    assert!(
        stderr.contains("supervisor exited during startup"),
        "{stderr}"
    );
    assert!(
        stderr.contains("invalid agent spec"),
        "log tail relayed: {stderr}"
    );
}

#[test]
fn compose_replay_detach_checks_the_run_before_spawning() {
    let home = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("compose.yaml"),
        "agents:\n  a:\n    image: a:latest\n",
    )
    .unwrap();
    for run_id in ["run-missing", "../../etc/passwd"] {
        let output = qontain_bin()
            .env("HOME", home.path())
            .env("QONTAIN_MOCK_RUNTIME", "1")
            .env("QONTAIN_FORCE_SUPERVISOR", "1")
            .args(["compose", "replay", run_id, "-d", "--file", "compose.yaml"])
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(!output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!stdout.contains("Supervisor started"), "{run_id}: {stdout}");
    }
    assert!(
        !home.path().join(".qontain/logs").exists() || {
            std::fs::read_dir(home.path().join(".qontain/logs"))
                .unwrap()
                .next()
                .is_none()
        }
    );
}

#[test]
fn supervisor_logs_of_same_named_compose_files_do_not_collide() {
    let home = tempfile::tempdir().unwrap();
    let mut logs = Vec::new();
    for _ in 0..2 {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("qontain-compose.yaml"),
            "agents:\n  solo:\n    image: solo:latest\n",
        )
        .unwrap();
        let output = qontain_bin()
            .env("HOME", home.path())
            .env("QONTAIN_MOCK_RUNTIME", "1")
            .env("QONTAIN_FORCE_SUPERVISOR", "1")
            .args(["compose", "up", "-d"])
            .current_dir(dir.path())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(output.status.success(), "{stdout}");
        let log = stdout
            .split("log ")
            .nth(1)
            .and_then(|rest| rest.split(')').next())
            .unwrap()
            .to_string();
        logs.push(log);
    }
    assert_ne!(logs[0], logs[1]);
    assert!(
        logs[0].contains("supervisor-qontain-compose-"),
        "{}",
        logs[0]
    );
}

#[test]
fn events_marks_messages_rejected_by_a_wire_schema() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".qontain").join("events");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("run-rej.jsonl"),
        r#"{"seq":0,"ts_ms":1,"kind":"channel_message","agent":"researcher","detail":{"channel":"findings","to_agent":"writer","outcome":"rejected_schema","violations":["missing required property confidence"]}}"#,
    )
    .unwrap();
    let output = qontain_bin()
        .env("HOME", home.path())
        .args(["events", "run-rej"])
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains("findings -> writer REJECTED by schema"),
        "{stdout}"
    );
}

#[test]
fn events_times_are_relative_to_the_first_event() {
    let home = tempfile::tempdir().unwrap();
    seed_events(home.path(), "run-rel");
    let output = qontain_bin()
        .env("HOME", home.path())
        .args(["events", "run-rel"])
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("0.000s"), "{stdout}");
    assert!(stdout.contains("1.500s"), "{stdout}");
}

/// A supervisor that can no longer read qontain's state (its ~/.qontain is
/// gone) gives up and exits instead of supervising nothing forever.
#[test]
fn a_supervisor_whose_state_vanished_exits() {
    let home = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("qontain-compose.yaml"),
        "agents:\n  solo:\n    image: solo:latest\n",
    )
    .unwrap();
    let output = qontain_bin()
        .env("HOME", home.path())
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .env("QONTAIN_FORCE_SUPERVISOR", "1")
        .args(["compose", "up", "-d"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(output.status.success(), "{stdout}");
    let pid: i32 = stdout
        .split("(pid ")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("no supervisor pid in {stdout}"));
    std::fs::remove_dir_all(home.path().join(".qontain")).unwrap();
    std::fs::set_permissions(
        home.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o500),
    )
    .unwrap();

    let alive = || unsafe { libc::kill(pid, 0) } == 0;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while alive() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    std::fs::set_permissions(
        home.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    if alive() {
        unsafe { libc::kill(pid, libc::SIGKILL) };
        panic!("supervisor {pid} kept running without its state");
    }
}

#[test]
fn verify_checks_the_hash_chain() {
    use qontain::state::events::{EventKind, EventLog, Outcome};
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join(".qontain/events/run-v.jsonl");
    let log = EventLog::create_at("run-v", path.clone()).unwrap();
    for host in ["a.example", "b.example", "c.example"] {
        log.append(
            EventKind::Egress,
            Outcome::Ok,
            "researcher",
            serde_json::json!({ "host": host }),
        );
    }
    let verify = |run: &str| {
        qontain_bin()
            .env("HOME", home.path())
            .args(["events", "--verify", run])
            .output()
            .unwrap()
    };

    let intact = verify("run-v");
    let stdout = String::from_utf8_lossy(&intact.stdout);
    assert!(intact.status.success(), "{stdout}");
    assert!(stdout.contains("3 events, hash chain intact"), "{stdout}");

    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replace("b.example", "evil.example")).unwrap();
    let broken = verify("run-v");
    assert!(!broken.status.success());
    let stdout = String::from_utf8_lossy(&broken.stdout);
    assert!(
        stdout.contains("line 3 (seq 2): prev_hash does not match"),
        "{stdout}"
    );
    assert!(String::from_utf8_lossy(&broken.stderr).contains("hash chain broken"));

    // Logs from before the chain existed are reported as unchained.
    seed_events(home.path(), "run-old");
    let old = verify("run-old");
    assert!(!old.status.success());
    assert!(String::from_utf8_lossy(&old.stdout).contains("no prev_hash"));
}
