mod common;

use common::state_fixture;
use qontain::state::events::{Event, EventKind, EventLog, Outcome};
use rstest::rstest;

#[test]
fn append_and_read_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("run-x.jsonl");

    let log = EventLog::create_at("run-x", path.clone()).unwrap();
    assert_eq!(log.run_id(), "run-x");

    log.append(
        EventKind::Egress,
        Outcome::Ok,
        "researcher",
        serde_json::json!({"host": "api.anthropic.com", "status": 200}),
    );
    log.append(
        EventKind::ToolCall,
        Outcome::DeniedNotAllowed,
        "coder",
        serde_json::json!({"tool": "web-search"}),
    );

    let events = EventLog::read_at(&path).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].seq, 0);
    assert_eq!(events[1].seq, 1);
    assert_eq!(events[0].kind, EventKind::Egress);
    assert_eq!(events[0].agent, "researcher");
    assert_eq!(events[1].kind, EventKind::ToolCall);
    assert_eq!(events[1].outcome(), Some(Outcome::DeniedNotAllowed));
    assert_eq!(events[1].detail["outcome"], "denied_not_allowed");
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
    log.append(EventKind::Egress, Outcome::Ok, "a", serde_json::json!({}));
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
        log.append(
            EventKind::ChannelMessage,
            Outcome::Ok,
            "a",
            serde_json::json!({}),
        );
    }

    let events = EventLog::read_at(&path).unwrap();
    assert_eq!(events.len(), 50);
    for (i, event) in events.iter().enumerate() {
        assert_eq!(event.seq, i as u64);
    }
}

#[test]
fn reopening_a_log_continues_its_sequence_numbers() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("run-r.jsonl");
    let log = EventLog::create_at("run-r", path.clone()).unwrap();
    log.append(EventKind::Egress, Outcome::Ok, "a", serde_json::json!({}));
    log.append(EventKind::Egress, Outcome::Ok, "a", serde_json::json!({}));
    drop(log);

    let reopened = EventLog::create_at("run-r", path.clone()).unwrap();
    reopened.append(EventKind::Egress, Outcome::Ok, "a", serde_json::json!({}));
    let seqs: Vec<u64> = EventLog::read_at(&path)
        .unwrap()
        .iter()
        .map(|e| e.seq)
        .collect();
    assert_eq!(seqs, [0, 1, 2], "a reopened log restarted its sequence");
}

#[test]
fn concurrent_appends_are_never_dropped_or_interleaved() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("run-c.jsonl");
    let log = std::sync::Arc::new(EventLog::create_at("run-c", path.clone()).unwrap());
    let handles: Vec<_> = (0..8)
        .map(|t| {
            let log = log.clone();
            std::thread::spawn(move || {
                for i in 0..100 {
                    log.append(
                        EventKind::ToolCall,
                        Outcome::Ok,
                        "a",
                        serde_json::json!({"t": t, "i": i, "pad": "x".repeat(4096)}),
                    );
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let events = EventLog::read_at(&path).unwrap();
    assert_eq!(events.len(), 800);
    let mut seqs: Vec<u64> = events.iter().map(|e| e.seq).collect();
    seqs.sort_unstable();
    assert_eq!(seqs, (0..800).collect::<Vec<_>>());
}

#[test]
fn event_logs_are_private_to_the_user() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("events/run-p.jsonl");
    EventLog::create_at("run-p", path.clone()).unwrap();
    let file_mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    let dir_mode = std::fs::metadata(path.parent().unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!((file_mode, dir_mode), (0o600, 0o700));
}

#[test]
fn event_serde_roundtrip() {
    let event = Event {
        seq: 7,
        ts_ms: 1234567890,
        kind: EventKind::EgressDenied,
        agent: "rogue".into(),
        detail: serde_json::json!({"reason": "not_in_allowlist"}),
        prev_hash: None,
    };
    let json = serde_json::to_string(&event).unwrap();
    let back: Event = serde_json::from_str(&json).unwrap();
    assert_eq!(back.seq, 7);
    assert_eq!(back.kind, EventKind::EgressDenied);
    assert!(json.contains(r#""kind":"egress_denied""#), "{json}");
    assert_eq!(back.agent, "rogue");
}

#[test]
fn run_id_validation_rejects_path_traversal_and_absolute() {
    // These would escape the events dir via PathBuf::join and enable
    // arbitrary file read (events) or arbitrary file create/append
    // (create via replay/supervise). Must be rejected.
    for bad in [
        "/tmp/pwned",
        "../../../etc/passwd",
        "../escape",
        "a/b",
        "",
        "with space",
        "semi;colon",
    ] {
        assert!(
            EventLog::validate_run_id(bad).is_err(),
            "should reject run id {bad:?}"
        );
        assert!(EventLog::read(bad).is_err(), "read should reject {bad:?}");
        assert!(
            EventLog::create(bad).is_err(),
            "create should reject {bad:?}"
        );
    }
    // A run id longer than 128 chars is rejected
    assert!(EventLog::validate_run_id(&"a".repeat(129)).is_err());
}

#[test]
fn run_id_validation_accepts_generated_shapes() {
    for good in ["run-abc123", "run_1", "RUN-2026", &"a".repeat(128)] {
        assert!(
            EventLog::validate_run_id(good).is_ok(),
            "should accept run id {good:?}"
        );
    }
}

#[test]
fn prune_old_runs_keeps_newest() {
    let home = tempfile::tempdir().unwrap();
    unsafe {
        std::env::set_var("HOME", home.path());
    }
    let dir = EventLog::events_dir().unwrap();

    // Create 5 run files with staggered mtimes (newest last)
    for i in 0..5 {
        let p = dir.join(format!("run-{i}.jsonl"));
        std::fs::write(&p, "{}").unwrap();
        // bump mtime ordering deterministically
        let t = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1000 + i);
        filetime_set(&p, t);
    }

    let removed = EventLog::prune_old_runs(2).unwrap();
    assert_eq!(removed, 3);

    let remaining = EventLog::list_runs().unwrap();
    assert_eq!(remaining.len(), 2);
    // The two newest (run-4, run-3) survive
    assert!(remaining.contains(&"run-4".to_string()));
    assert!(remaining.contains(&"run-3".to_string()));
}

// Minimal mtime setter without adding a dep: use utimensat via std is not
// available, so shell out to `touch -d` is overkill; instead rely on
// creation order + a tiny sleep. Fallback: set via filetime-like.
fn filetime_set(path: &std::path::Path, t: std::time::SystemTime) {
    // Use utimensat through libc.
    use std::os::unix::ffi::OsStrExt;
    let secs = t.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let times = [
        libc::timespec {
            tv_sec: secs,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: secs,
            tv_nsec: 0,
        },
    ];
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    unsafe {
        libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), 0);
    }
}

fn chained_log(dir: &tempfile::TempDir, events: usize) -> std::path::PathBuf {
    let path = dir.path().join("run-h.jsonl");
    let log = EventLog::create_at("run-h", path.clone()).unwrap();
    for i in 0..events {
        log.append(
            EventKind::Egress,
            Outcome::Ok,
            "a",
            serde_json::json!({ "n": i }),
        );
    }
    path
}

type LineEdit = fn(&mut Vec<String>);

fn rewrite_lines(path: &std::path::Path, edit: impl FnOnce(&mut Vec<String>)) {
    let mut lines: Vec<String> = std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    edit(&mut lines);
    std::fs::write(path, lines.join("\n") + "\n").unwrap();
}

#[test]
fn every_event_chains_to_the_line_before_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = chained_log(&dir, 3);
    let events = EventLog::read_at(&path).unwrap();
    assert_eq!(
        events[0].prev_hash.as_deref(),
        Some(qontain::state::events::GENESIS_HASH)
    );
    let first_line = std::fs::read_to_string(&path).unwrap();
    let first_line = first_line.lines().next().unwrap();
    assert_eq!(
        events[1].prev_hash.as_deref(),
        Some(qontain::state::events::sha256_hex(first_line.as_bytes()).as_str())
    );
    let verification = EventLog::verify_at(&path).unwrap();
    assert!(verification.intact(), "{:?}", verification.problems);
    assert_eq!(verification.events, 3);

    // Reopening continues the chain.
    let reopened = EventLog::create_at("run-h", path.clone()).unwrap();
    reopened.append(EventKind::ToolCall, Outcome::Ok, "a", serde_json::json!({}));
    let verification = EventLog::verify_at(&path).unwrap();
    assert!(verification.intact(), "{:?}", verification.problems);
    assert_eq!(verification.events, 4);
}

#[test]
fn verify_finds_edited_removed_reordered_and_foreign_lines() {
    let cases: [(&str, LineEdit); 4] = [
        ("edited", |lines| {
            lines[1] = lines[1].replace(r#""n":1"#, r#""n":7"#)
        }),
        ("removed", |lines| {
            lines.remove(1);
        }),
        ("reordered", |lines| lines.swap(1, 2)),
        ("inserted", |lines| lines.insert(1, "not an event".into())),
    ];
    for (what, edit) in cases {
        let dir = tempfile::tempdir().unwrap();
        let path = chained_log(&dir, 4);
        rewrite_lines(&path, edit);
        let verification = EventLog::verify_at(&path).unwrap();
        assert!(!verification.intact(), "{what} line not detected");
    }
}

#[test]
fn a_cut_off_line_does_not_break_the_chain_of_later_events() {
    let dir = tempfile::tempdir().unwrap();
    let path = chained_log(&dir, 2);
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    write!(f, "{{\"seq\": 2, \"cut").unwrap();
    drop(f);
    let log = EventLog::create_at("run-h", path.clone()).unwrap();
    log.append(EventKind::Egress, Outcome::Ok, "a", serde_json::json!({}));
    let events = EventLog::read_at(&path).unwrap();
    assert_eq!(events.len(), 3, "the next event starts on its own line");
    let verification = EventLog::verify_at(&path).unwrap();
    assert_eq!(verification.events, 3);
    assert_eq!(
        verification.problems.len(),
        1,
        "only the cut-off line: {:?}",
        verification.problems
    );
}

#[test]
fn past_the_byte_cap_bodies_are_dropped_and_metadata_kept() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("run-cap.jsonl");
    let log = EventLog::create_at("run-cap", path.clone())
        .unwrap()
        .with_max_bytes(600);
    let body = "x".repeat(200);
    for i in 0..5 {
        log.append(
            EventKind::Egress,
            Outcome::Ok,
            "a",
            serde_json::json!({ "n": i, "request_body": body, "response_body": body }),
        );
    }
    let events = EventLog::read_at(&path).unwrap();
    let truncated: Vec<_> = events
        .iter()
        .filter(|e| e.kind == EventKind::RecorderTruncated)
        .collect();
    assert_eq!(truncated.len(), 1);
    assert_eq!(truncated[0].detail["max_bytes"], 600);
    let egress: Vec<_> = events
        .iter()
        .filter(|e| e.kind == EventKind::Egress)
        .collect();
    assert_eq!(egress.len(), 5, "every event is still recorded");
    assert_eq!(egress[0].detail["request_body"], body.as_str());
    let last = egress.last().unwrap();
    assert_eq!(last.detail["n"], 4);
    assert!(last.detail.get("request_body").is_none());
    assert!(last.detail.get("response_body").is_none());
    assert_eq!(last.detail["bodies_dropped"], true);
    assert!(EventLog::verify_at(&path).unwrap().intact());

    // A reopened log remembers that it is over its cap.
    let reopened = EventLog::create_at("run-cap", path.clone())
        .unwrap()
        .with_max_bytes(600);
    reopened.append(
        EventKind::ToolCall,
        Outcome::Ok,
        "a",
        serde_json::json!({ "request_body": "y" }),
    );
    let events = EventLog::read_at(&path).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == EventKind::RecorderTruncated)
            .count(),
        1
    );
    assert!(events.last().unwrap().detail.get("request_body").is_none());
}

fn truncation_notices(path: &std::path::PathBuf) -> Vec<Event> {
    EventLog::read_at(path)
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == EventKind::RecorderTruncated)
        .collect()
}

fn append_body(log: &EventLog, body: &str) {
    log.append(
        EventKind::Egress,
        Outcome::Ok,
        "a",
        serde_json::json!({ "request_body": body }),
    );
}

#[rstest]
#[case::exactly_at_the_cap(0, true)]
#[case::one_byte_over_the_cap(1, false)]
fn a_body_is_kept_up_to_the_byte_cap(#[case] over: u64, #[case] kept: bool) {
    let body = "x".repeat(100);
    let size = serde_json::to_vec(&serde_json::json!({ "outcome": "ok", "request_body": body }))
        .unwrap()
        .len() as u64;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("run-edge.jsonl");
    let log = EventLog::create_at("run-edge", path.clone())
        .unwrap()
        .with_max_bytes(size - over);
    append_body(&log, &body);
    let last = EventLog::read_at(&path).unwrap().pop().unwrap();
    assert_eq!(last.detail.get("request_body").is_some(), kept);
    assert_eq!(truncation_notices(&path).is_empty(), kept);
}

#[test]
fn events_without_bodies_never_reach_the_byte_cap() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("run-meta.jsonl");
    let log = EventLog::create_at("run-meta", path.clone())
        .unwrap()
        .with_max_bytes(1);
    for i in 0..3 {
        log.append(
            EventKind::Egress,
            Outcome::Ok,
            "a",
            serde_json::json!({ "n": i }),
        );
    }
    assert!(truncation_notices(&path).is_empty());
    assert_eq!(EventLog::read_at(&path).unwrap().len(), 3);
}

#[test]
fn bodies_are_recorded_under_the_default_cap_also_after_reopening() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("run-default.jsonl");
    append_body(
        &EventLog::create_at("run-default", path.clone()).unwrap(),
        "first",
    );
    append_body(
        &EventLog::create_at("run-default", path.clone()).unwrap(),
        "second",
    );
    let bodies: Vec<_> = EventLog::read_at(&path)
        .unwrap()
        .iter()
        .map(|e| e.detail["request_body"].clone())
        .collect();
    assert_eq!(bodies, ["first", "second"]);
}

#[test]
fn the_newline_ending_a_cut_off_line_counts_toward_the_byte_cap() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("run-torn.jsonl");
    let fragment = "{\"seq\": 0, \"cut";
    std::fs::write(&path, fragment).unwrap();
    let log = EventLog::create_at("run-torn", path.clone())
        .unwrap()
        .with_max_bytes(1);
    append_body(&log, "x");
    let notices = truncation_notices(&path);
    assert_eq!(notices[0].detail["bytes"], fragment.len() as u64 + 1);
}

#[cfg(target_os = "linux")]
#[test]
fn a_failed_write_is_reported_and_marks_the_log_unhealthy() {
    let log = EventLog::create_at("run-full", "/dev/full".into()).unwrap();
    assert!(log.healthy());
    let err = log
        .try_append(EventKind::Egress, Outcome::Ok, "a", serde_json::json!({}))
        .unwrap_err();
    assert!(err.to_string().contains("flight recorder"), "{err}");
    assert!(!log.healthy());
}

#[test]
fn current_events_load() {
    let events = EventLog::read_at(&state_fixture("current/events.jsonl")).unwrap();
    assert_eq!(events.len(), 10);
    assert_eq!(events[0].kind, EventKind::Egress);
    assert_eq!(events[0].outcome(), Some(Outcome::Ok));
    assert_eq!(events[2].outcome(), Some(Outcome::DeniedNotInAllowlist));
    assert_eq!(events[4].outcome(), Some(Outcome::RejectedSchema));
    assert_eq!(events[7].outcome(), Some(Outcome::DeniedNotAllowed));
    let seqs: Vec<u64> = events.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, (0..10).collect::<Vec<_>>());
}

#[test]
fn v0_events_without_detail_or_outcome_and_a_torn_last_line_load() {
    let events = EventLog::read_at(&state_fixture("v0/events.jsonl")).unwrap();
    assert_eq!(
        events.len(),
        3,
        "the torn final line is skipped, the rest kept"
    );
    assert_eq!(events[1].kind, EventKind::ToolCall);
    assert!(events[1].detail.is_null());
    assert!(events.iter().all(|e| e.outcome().is_none()));
    assert_eq!(events[0].detail["prompt_tokens"], 600);
}

#[test]
fn a_line_cut_inside_a_multibyte_character_does_not_hide_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("run-utf8.jsonl");
    let log = EventLog::create_at("run-utf8", path.clone()).unwrap();
    log.append(
        EventKind::Egress,
        Outcome::Ok,
        "a",
        serde_json::json!({"note": "café"}),
    );
    drop(log);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(b"{\"seq\":1,\"detail\":\"caf\xC3");
    std::fs::write(&path, bytes).unwrap();

    let events = EventLog::read_at(&path).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].detail["note"], "café");
}

#[test]
fn a_sequence_number_at_the_maximum_is_reported_not_a_panic() {
    let dir = tempfile::tempdir().unwrap();
    let path = chained_log(&dir, 2);
    rewrite_lines(&path, |lines| {
        let mut event: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
        event["seq"] = u64::MAX.into();
        lines[0] = event.to_string();
    });
    let verification = EventLog::verify_at(&path).unwrap();
    assert!(
        verification
            .problems
            .iter()
            .any(|p| p == &format!("line 2: seq 1 follows seq {}", u64::MAX)),
        "{:?}",
        verification.problems
    );

    let log = EventLog::create_at("run-max", path.clone()).unwrap();
    log.append(EventKind::Egress, Outcome::Ok, "a", serde_json::json!({}));
    assert_eq!(
        EventLog::read_at(&path).unwrap().last().unwrap().seq,
        u64::MAX
    );
}
