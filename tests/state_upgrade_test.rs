//! State written by earlier qontain versions must keep loading: a host
//! upgraded with agents running still has to find, inspect and stop them.
//! tests/fixtures/state/current is the format written today; v0 holds the
//! older shapes the code still accepts (fields added later default). When a
//! format changes, add the old shape as a new fixture rather than editing
//! these.

use qontain::state::StateStore;
use qontain::state::events::{EventKind, EventLog, Outcome};
use qontain::state::supervisor::SupervisorState;
use qontain::state::usage::UsageStore;
use std::path::{Path, PathBuf};

/// A copy of a fixture in a fresh directory: loading a corrupt file moves
/// it aside, which must not touch the fixture.
fn copy(fixture: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let name = Path::new(fixture).file_name().unwrap();
    let path = dir.path().join(name);
    std::fs::copy(format!("tests/fixtures/state/{fixture}"), &path).unwrap();
    (dir, path)
}

fn json(fixture: &str) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(format!("tests/fixtures/state/{fixture}")).unwrap())
        .unwrap()
}

#[test]
fn current_state_loads_and_round_trips() {
    let (_dir, path) = copy("current/state.json");
    let store = StateStore::with_path(path.clone()).unwrap();
    let researcher = store.get_agent("researcher").unwrap().unwrap();
    assert_eq!(researcher.pid, 41213);
    assert_eq!(researcher.ports, [(8080, 8080)]);
    assert_eq!(researcher.pid_start_time, Some(912345));
    assert_eq!(researcher.instance_id.as_deref(), Some("i-7c1d2e3f"));
    let budget = researcher.budget.unwrap();
    assert_eq!(budget.max_tokens, Some(100000));
    assert_eq!(budget.concurrency_limit(), 4);
    let coder = store
        .get_agent("0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e")
        .unwrap()
        .unwrap();
    assert_eq!(coder.name, "coder");
    assert!(coder.budget.is_none());

    // Rewriting the file keeps every field the fixture has.
    store.remove_agent("nobody").unwrap();
    let rewritten: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(rewritten, json("current/state.json"));
}

#[test]
fn v0_state_without_later_fields_loads() {
    let (_dir, path) = copy("v0/state.json");
    let store = StateStore::with_path(path.clone()).unwrap();
    let mut agents = store.list_agents().unwrap();
    agents.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(agents.len(), 2);
    let (budgeted, legacy) = (&agents[0], &agents[1]);
    assert_eq!(legacy.name, "legacy");
    assert_eq!(legacy.ports, [(9000, 8080)]);
    assert_eq!(legacy.pid_start_time, None);
    assert!(legacy.budget.is_none());
    assert!(legacy.instance_id.is_none());
    let budget = budgeted.budget.as_ref().unwrap();
    assert_eq!(budget.max_tokens, Some(5000));
    assert_eq!(
        budget.concurrency_limit(),
        qontain::spec::budget::DEFAULT_MAX_CONCURRENT_REQUESTS
    );
    assert_eq!(budget.on_exceed, qontain::spec::BudgetAction::Stop);
    assert!(
        path.exists(),
        "an old state file was moved aside as corrupt"
    );
}

#[test]
fn current_and_v0_usage_load() {
    for (fixture, agent, tokens, tool_calls) in [
        ("current/usage.json", "researcher", 15900, 6),
        ("v0/usage.json", "legacy", 1000, 0),
    ] {
        let (_dir, path) = copy(fixture);
        let usage = UsageStore::with_path(path.clone()).unwrap();
        let got = usage.get(agent).unwrap();
        assert_eq!(got.total_tokens(), tokens, "{fixture}");
        assert_eq!(got.tool_calls, tool_calls, "{fixture}");
        assert!(got.cost_usd > 0.0, "{fixture}");
        assert!(path.exists(), "{fixture} was moved aside as corrupt");
    }
    let (_dir, path) = copy("current/usage.json");
    let all = UsageStore::with_path(path).unwrap().all().unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all["coder"].requests, 2);
}

#[test]
fn usage_written_today_is_read_back_by_a_fresh_store() {
    let (_dir, path) = copy("v0/usage.json");
    let usage = UsageStore::with_path(path.clone()).unwrap();
    usage.record("legacy", 10, 5, 0.001, 1, 1).unwrap();
    usage.record_tool_call("legacy").unwrap();
    usage.flush().unwrap();
    let on_disk: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(on_disk["agents"]["legacy"]["prompt_tokens"], 910);
    assert_eq!(on_disk["agents"]["legacy"]["tool_calls"], 1);
}

#[test]
fn current_events_load() {
    let events =
        EventLog::read_at(&PathBuf::from("tests/fixtures/state/current/events.jsonl")).unwrap();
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
    let events = EventLog::read_at(&PathBuf::from("tests/fixtures/state/v0/events.jsonl")).unwrap();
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
fn current_supervisor_state_loads() {
    let state: SupervisorState = serde_json::from_value(json("current/supervisor.json")).unwrap();
    assert_eq!(state.pid, 50211);
    assert_eq!(state.broker_port, Some(41877));
    assert!(state.state_file.is_none());
    let mut written = serde_json::to_value(&state).unwrap();
    written.as_object_mut().unwrap().remove("state_file");
    assert_eq!(written, json("current/supervisor.json"));
}
