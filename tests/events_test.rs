use qontain::state::events::{Event, EventLog, kind};

#[test]
fn append_and_read_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("run-x.jsonl");

    let log = EventLog::create_at("run-x", path.clone()).unwrap();
    assert_eq!(log.run_id(), "run-x");

    log.append(
        kind::EGRESS,
        "researcher",
        serde_json::json!({"host": "api.anthropic.com", "status": 200}),
    );
    log.append(
        kind::TOOL_CALL,
        "coder",
        serde_json::json!({"tool": "web-search", "outcome": "ok"}),
    );

    let events = EventLog::read_at(&path).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].seq, 0);
    assert_eq!(events[1].seq, 1);
    assert_eq!(events[0].kind, kind::EGRESS);
    assert_eq!(events[0].agent, "researcher");
    assert_eq!(events[1].kind, kind::TOOL_CALL);
    assert_eq!(
        events[0].detail.get("host").and_then(|v| v.as_str()),
        Some("api.anthropic.com")
    );
}

#[test]
fn corrupt_lines_are_skipped_not_fatal() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("run-y.jsonl");

    let log = EventLog::create_at("run-y", path.clone()).unwrap();
    log.append(kind::EGRESS, "a", serde_json::json!({}));
    drop(log);

    // Simulate a crash mid-write: append a truncated line
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    write!(f, "{{\"seq\": 99, \"trunca").unwrap();
    drop(f);

    let events = EventLog::read_at(&path).unwrap();
    assert_eq!(events.len(), 1);
}

#[test]
fn reading_missing_log_errors() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("does-not-exist.jsonl");
    assert!(EventLog::read_at(&path).is_err());
}

#[test]
fn sequence_numbers_are_monotonic() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("run-z.jsonl");
    let log = EventLog::create_at("run-z", path.clone()).unwrap();

    for _ in 0..50 {
        log.append(kind::CHANNEL_MESSAGE, "a", serde_json::json!({}));
    }

    let events = EventLog::read_at(&path).unwrap();
    assert_eq!(events.len(), 50);
    for (i, event) in events.iter().enumerate() {
        assert_eq!(event.seq, i as u64);
    }
}

#[test]
fn event_serde_roundtrip() {
    let event = Event {
        seq: 7,
        ts_ms: 1234567890,
        kind: kind::EGRESS_DENIED.into(),
        agent: "rogue".into(),
        detail: serde_json::json!({"reason": "not_in_allowlist"}),
    };
    let json = serde_json::to_string(&event).unwrap();
    let back: Event = serde_json::from_str(&json).unwrap();
    assert_eq!(back.seq, 7);
    assert_eq!(back.kind, "egress_denied");
    assert_eq!(back.agent, "rogue");
}
