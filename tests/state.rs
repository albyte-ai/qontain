mod common;

use common::{copy_state_fixture, state_fixture_json};
use qontain::state::{AgentState, StateStore};

fn test_store() -> (StateStore, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = StateStore::with_path(dir.path().join("state.json")).unwrap();
    (store, dir)
}

fn agent(id: &str, pid: u32) -> AgentState {
    AgentState {
        id: id.into(),
        name: format!("name-{id}"),
        image: "img".into(),
        pid,
        ports: vec![],
        started_at: "now".into(),
        isolation: "native".into(),
        cgroup_path: None,
        container_ip: None,
        ..Default::default()
    }
}

#[test]
fn state_store_register_and_list() {
    let (store, _dir) = test_store();
    let pid = dead_pid();

    let agent = AgentState {
        id: "abc123".into(),
        name: "test-agent".into(),
        image: "python:3.12".into(),
        pid,
        ports: vec![(8080, 8080)],
        started_at: "2026-01-01T00:00:00Z".into(),
        isolation: "native".into(),
        cgroup_path: Some("/sys/fs/cgroup/qontain/test-agent".into()),
        container_ip: Some("10.200.1.2".into()),
        ..Default::default()
    };

    store.register_agent(agent).unwrap();

    let agents = store.list_agents().unwrap();
    assert_eq!(agents.len(), 1);
    assert_eq!(agents[0].name, "test-agent");
    assert_eq!(agents[0].pid, pid);
}

#[test]
fn state_store_get_by_id() {
    let (store, _dir) = test_store();

    store
        .register_agent(AgentState {
            id: "id-1".into(),
            name: "agent-alpha".into(),
            image: "img".into(),
            pid: dead_pid(),
            ports: vec![],
            started_at: "now".into(),
            isolation: "native".into(),
            cgroup_path: None,
            container_ip: None,
            ..Default::default()
        })
        .unwrap();

    let found = store.get_agent("id-1").unwrap();
    assert!(found.is_some());
    assert_eq!(found.unwrap().name, "agent-alpha");

    let not_found = store.get_agent("nonexistent").unwrap();
    assert!(not_found.is_none());
}

#[test]
fn state_store_get_by_name() {
    let (store, _dir) = test_store();

    store
        .register_agent(AgentState {
            id: "id-2".into(),
            name: "my-agent".into(),
            image: "img".into(),
            pid: dead_pid(),
            ports: vec![],
            started_at: "now".into(),
            isolation: "docker".into(),
            cgroup_path: None,
            container_ip: None,
            ..Default::default()
        })
        .unwrap();

    let found = store.get_agent("my-agent").unwrap();
    assert!(found.is_some());
    assert_eq!(found.unwrap().id, "id-2");
}

#[test]
fn state_store_remove() {
    let (store, _dir) = test_store();

    store
        .register_agent(AgentState {
            id: "to-remove".into(),
            name: "dying".into(),
            image: "img".into(),
            pid: dead_pid(),
            ports: vec![],
            started_at: "now".into(),
            isolation: "native".into(),
            cgroup_path: None,
            container_ip: None,
            ..Default::default()
        })
        .unwrap();

    store.remove_agent("to-remove").unwrap();
    let agents = store.list_agents().unwrap();
    assert!(agents.is_empty());
}

#[test]
fn state_store_empty_on_fresh_start() {
    let (store, _dir) = test_store();
    let agents = store.list_agents().unwrap();
    assert!(agents.is_empty());
}

#[test]
fn state_store_multiple_agents() {
    let (store, _dir) = test_store();

    for i in 0..5 {
        store
            .register_agent(AgentState {
                id: format!("id-{}", i),
                name: format!("agent-{}", i),
                image: "img".into(),
                pid: dead_pid(),
                ports: vec![(8080 + i as u16, 8080)],
                started_at: "now".into(),
                isolation: "native".into(),
                cgroup_path: None,
                container_ip: None,
                ..Default::default()
            })
            .unwrap();
    }

    let agents = store.list_agents().unwrap();
    assert_eq!(agents.len(), 5);
}

/// The pid of a process that has exited and been reaped, so it names nothing
/// and nothing real can be signalled through it.
fn dead_pid() -> u32 {
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let pid = child.id();
    child.wait().unwrap();
    pid
}

#[test]
fn concurrent_registrations_and_removals_are_never_lost() {
    let (_, dir) = test_store();
    let path = dir.path().join("state.json");
    let handles: Vec<_> = (0..8)
        .map(|t| {
            let path = path.clone();
            std::thread::spawn(move || {
                // Separate stores, as separate qontain processes would have.
                let store = StateStore::with_path(path).unwrap();
                for i in 0..5 {
                    store.register_agent(agent(&format!("{t}-{i}"), 0)).unwrap();
                }
                store.remove_agent(&format!("{t}-0")).unwrap();
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let agents = StateStore::with_path(path).unwrap().list_agents().unwrap();
    assert_eq!(agents.len(), 8 * 4);
}

#[test]
fn a_corrupt_state_file_fails_once_and_is_kept_for_inspection() {
    let (store, dir) = test_store();
    std::fs::write(dir.path().join("state.json"), "{ broken").unwrap();
    let err = store.list_agents().unwrap_err().to_string();
    assert!(err.contains("corrupt"), "{err}");
    assert!(dir.path().join("state.json.corrupt").exists());
    assert!(store.list_agents().unwrap().is_empty());
    store.register_agent(agent("fresh", 0)).unwrap();
    assert_eq!(store.list_agents().unwrap().len(), 1);
}

#[test]
fn current_state_loads_and_round_trips() {
    let (_dir, path) = copy_state_fixture("current/state.json");
    let store = StateStore::with_path(path.clone()).unwrap();
    let researcher = store.get_agent("researcher").unwrap().unwrap();
    assert_eq!(researcher.pid, 41213);
    assert_eq!(researcher.ports, [(8080, 8080)]);
    assert_eq!(researcher.pid_start_time, Some(912345));
    assert_eq!(researcher.instance_id.as_deref(), Some("i-7c1d2e3f"));
    let budget = researcher.budget.unwrap();
    assert_eq!(budget.max_tokens, Some(100000));
    assert_eq!(budget.concurrency_limit(), 4);
    let grants = researcher.grants.unwrap();
    assert_eq!(grants.mcp[0].name, "issues");
    assert_eq!(grants.mcp[0].tools, ["get_issue"]);
    let coder = store
        .get_agent("0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e")
        .unwrap()
        .unwrap();
    assert_eq!(coder.name, "coder");
    assert!(coder.budget.is_none());
    assert!(coder.grants.is_none());

    // Rewriting the file keeps every field the fixture has.
    store.remove_agent("nobody").unwrap();
    let rewritten: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(rewritten, state_fixture_json("current/state.json"));
}

#[test]
fn v0_state_without_later_fields_loads() {
    let (_dir, path) = copy_state_fixture("v0/state.json");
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
