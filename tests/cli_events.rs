//! `qontain events`: reading, filtering and verifying the flight recorder.
//! The text rendering of a fixed log is snapshotted in tests/snapshots.

mod common;

use common::{Sandbox, fails, ok, usage_error};
use qontain::state::events::{EventKind, EventLog, Outcome};

const EVENTS: &[&str] = &[
    r#"{"seq":0,"ts_ms":1000,"kind":"egress","agent":"researcher","detail":{"host":"api.anthropic.com","status":200,"prompt_tokens":600,"completion_tokens":400,"cost_usd":0.0078,"response_body":"{}"}}"#,
    r#"{"seq":1,"ts_ms":1500,"kind":"tool_call","agent":"coder","detail":{"tool":"web-search","outcome":"ok"}}"#,
    r#"{"seq":2,"ts_ms":2000,"kind":"egress_denied","agent":"rogue","detail":{"host":"evil.example.com","reason":"not_in_allowlist"}}"#,
    r#"{"seq":3,"ts_ms":2500,"kind":"channel_message","agent":"researcher","detail":{"channel":"findings","to_agent":"coder","bytes":42,"status":200}}"#,
];

#[test]
fn a_run_is_shown_as_a_table_with_times_relative_to_its_first_event() {
    let s = Sandbox::new();
    s.write_events("run-abc", EVENTS);
    let stdout = ok(s.cmd().args(["events", "run-abc"]));
    for needle in [
        "Run: run-abc (4 events)",
        "api.anthropic.com",
        "web-search -> ok",
        "not_in_allowlist",
        "findings -> coder (42 bytes)",
        "0.000s",
        "1.500s",
    ] {
        assert!(stdout.contains(needle), "{needle}: {stdout}");
    }
}

#[test]
fn without_a_run_the_most_recent_is_shown() {
    let s = Sandbox::new();
    s.write_events("run-only", EVENTS);
    assert!(ok(s.cmd().arg("events")).contains("Run: run-only"));
}

#[test]
fn list_shows_every_run_as_text_and_json() {
    let s = Sandbox::new();
    assert!(ok(s.cmd().args(["events", "--list"])).contains("(no recorded runs)"));
    s.write_events("run-one", EVENTS);
    s.write_events("run-two", EVENTS);
    let stdout = ok(s.cmd().args(["events", "--list"]));
    assert!(
        stdout.contains("run-one") && stdout.contains("run-two"),
        "{stdout}"
    );
    let runs: serde_json::Value =
        serde_json::from_str(&ok(s.cmd().args(["events", "--list", "--json"]))).unwrap();
    let mut ids: Vec<_> = runs
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["run_id"].as_str().unwrap().to_string())
        .collect();
    ids.sort();
    assert_eq!(ids, ["run-one", "run-two"]);
}

#[test]
fn events_are_filtered_by_agent_and_by_kind() {
    let s = Sandbox::new();
    s.write_events("run-f", EVENTS);
    let stdout = ok(s.cmd().args(["events", "run-f", "--agent", "coder"]));
    assert!(stdout.contains("(1 events)"), "{stdout}");
    assert!(stdout.contains("web-search"), "{stdout}");
    assert!(!stdout.contains("api.anthropic.com"), "{stdout}");

    let stdout = ok(s.cmd().args(["events", "run-f", "--kind", "egress_denied"]));
    assert!(stdout.contains("(1 events)"), "{stdout}");
    assert!(stdout.contains("rogue"), "{stdout}");
}

#[test]
fn an_unknown_kind_is_refused_with_the_valid_ones() {
    let s = Sandbox::new();
    s.write_events("run-k", EVENTS);
    let stderr = usage_error(s.cmd().args(["events", "run-k", "--kind", "egres"]));
    assert!(stderr.contains("egress_denied"), "{stderr}");
}

#[test]
fn json_prints_one_event_per_line() {
    let s = Sandbox::new();
    s.write_events("run-j", EVENTS);
    let stdout = ok(s.cmd().args(["events", "run-j", "--json"]));
    let seqs: Vec<u64> = stdout
        .lines()
        .map(|l| {
            serde_json::from_str::<serde_json::Value>(l).unwrap()["seq"]
                .as_u64()
                .unwrap()
        })
        .collect();
    assert_eq!(seqs, [0, 1, 2, 3]);
}

#[test]
fn an_unknown_run_or_no_runs_at_all_is_an_error() {
    let s = Sandbox::new();
    fails(s.cmd().args(["events", "run-nope"]));
    let stderr = fails(s.cmd().arg("events"));
    assert!(stderr.contains("No recorded runs"), "{stderr}");
}

#[test]
fn terminal_control_characters_are_escaped() {
    let s = Sandbox::new();
    // An agent controls its name in some paths, the hosts it asks for and
    // the tool names it sends: all are printed.
    s.write_events(
        "run-esc",
        &[
            r#"{"seq":0,"ts_ms":1,"kind":"egress_denied","agent":"evil\u001b]0;pwned\u0007","detail":{"host":"x\u001b[2J.com","reason":"r\rfake"}}"#,
            r#"{"seq":1,"ts_ms":2,"kind":"tool_call\u001b[31m","agent":"a","detail":{"tool":"t\u202egnp.exe","outcome":"ok"}}"#,
        ],
    );
    let stdout = ok(s.cmd().args(["events", "run-esc"]));
    for raw in ['\x1b', '\x07', '\r', '\u{202e}'] {
        assert!(!stdout.contains(raw), "{raw:?} printed raw: {stdout:?}");
    }
    assert!(stdout.contains("x\\u{1b}[2J.com"), "{stdout}");
    assert!(stdout.contains("evil\\u{1b}]0;pwned\\u{7}"), "{stdout}");
}

#[test]
fn messages_rejected_by_a_wire_schema_are_marked() {
    let s = Sandbox::new();
    s.write_events(
        "run-rej",
        &[
            r#"{"seq":0,"ts_ms":1,"kind":"channel_message","agent":"researcher","detail":{"channel":"findings","to_agent":"writer","outcome":"rejected_schema","violations":["missing required property confidence"]}}"#,
        ],
    );
    let stdout = ok(s.cmd().args(["events", "run-rej"]));
    assert!(
        stdout.contains("findings -> writer REJECTED by schema"),
        "{stdout}"
    );
}

#[test]
fn verify_reports_an_intact_chain_an_edit_and_an_unchained_log() {
    let s = Sandbox::new();
    let path = s.qontain_dir().join("events/run-v.jsonl");
    let log = EventLog::create_at("run-v", path.clone()).unwrap();
    for host in ["a.example", "b.example", "c.example"] {
        log.append(
            EventKind::Egress,
            Outcome::Ok,
            "researcher",
            serde_json::json!({ "host": host }),
        );
    }
    let stdout = ok(s.cmd().args(["events", "--verify", "run-v"]));
    assert!(stdout.contains("3 events, hash chain intact"), "{stdout}");

    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replace("b.example", "evil.example")).unwrap();
    let (out, stdout, stderr) = common::run(s.cmd().args(["events", "--verify", "run-v"]));
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stdout.contains("line 3 (seq 2): prev_hash does not match"),
        "{stdout}"
    );
    assert!(stderr.contains("hash chain broken"), "{stderr}");

    s.write_events("run-old", EVENTS);
    let (out, stdout, _) = common::run(s.cmd().args(["events", "--verify", "run-old"]));
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout.contains("no prev_hash"), "{stdout}");
}

#[test]
fn the_text_rendering_of_a_recorded_run_is_unchanged() {
    let s = Sandbox::new();
    std::fs::copy(
        "tests/fixtures/events/run-fixture.jsonl",
        s.write_state("events/run-fixture.jsonl", ""),
    )
    .unwrap();
    insta::assert_snapshot!("events_text", ok(s.cmd().args(["events", "run-fixture"])));
    insta::assert_snapshot!(
        "events_text_filtered",
        ok(s.cmd().args([
            "events",
            "run-fixture",
            "--agent",
            "writer",
            "--kind",
            "egress_denied"
        ]))
    );
}
