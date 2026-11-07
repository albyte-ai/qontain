use qontain::state::{AgentState, StateStore};

fn test_store() -> StateStore {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.into_path().join("state.json");
    StateStore::with_path(path).unwrap()
}

#[test]
fn state_store_register_and_list() {
    let store = test_store();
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
    let store = test_store();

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
    let store = test_store();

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
    let store = test_store();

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
fn state_store_is_agent_alive_nonexistent_pid() {
    let store = test_store();
    assert!(!store.is_agent_alive(99999999));
}

#[test]
fn state_store_is_agent_alive_self() {
    let store = test_store();
    let my_pid = std::process::id();
    assert!(store.is_agent_alive(my_pid));
}

#[test]
fn state_store_empty_on_fresh_start() {
    let store = test_store();
    let agents = store.list_agents().unwrap();
    assert!(agents.is_empty());
}

#[test]
fn state_store_multiple_agents() {
    let store = test_store();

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

#[test]
fn state_store_cleanup_removes_dead_pids() {
    let store = test_store();

    store
        .register_agent(AgentState {
            id: "dead".into(),
            name: "dead-agent".into(),
            image: "img".into(),
            pid: 99999999, // doesn't exist
            ports: vec![],
            started_at: "now".into(),
            isolation: "native".into(),
            cgroup_path: None,
            container_ip: None,
            ..Default::default()
        })
        .unwrap();

    store
        .register_agent(AgentState {
            id: "alive".into(),
            name: "alive-agent".into(),
            image: "img".into(),
            pid: std::process::id(),
            ports: vec![],
            started_at: "now".into(),
            isolation: "native".into(),
            cgroup_path: None,
            container_ip: None,
            ..Default::default()
        })
        .unwrap();

    store.cleanup_dead_agents().unwrap();

    let agents = store.list_agents().unwrap();
    assert_eq!(agents.len(), 1);
    assert_eq!(agents[0].name, "alive-agent");
}

/// The pid of a process that has exited and been reaped, so it names nothing
/// and nothing real can be signalled through it.
fn dead_pid() -> u32 {
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let pid = child.id();
    child.wait().unwrap();
    pid
}
