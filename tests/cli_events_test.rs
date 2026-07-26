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
fn events_list_run_roundtrip_via_eventlog_create() {
    // Cover EventLog::create + list_runs + read (the HOME-based paths)
    let home = tempfile::tempdir().unwrap();
    unsafe {
        std::env::set_var("HOME", home.path());
    }

    let log = qontain::state::events::EventLog::create("run-home").unwrap();
    log.append("egress", "a", serde_json::json!({"host": "x"}));

    let runs = qontain::state::events::EventLog::list_runs().unwrap();
    assert!(runs.contains(&"run-home".to_string()));

    let events = qontain::state::events::EventLog::read("run-home").unwrap();
    assert_eq!(events.len(), 1);
}
