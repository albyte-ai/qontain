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
fn state_store_is_agent_alive_nonexistent_pid() {
    let (store, _dir) = test_store();
    assert!(!store.is_agent_alive(99999999));
}

#[test]
fn state_store_is_agent_alive_self() {
    let (store, _dir) = test_store();
    let my_pid = std::process::id();
    assert!(store.is_agent_alive(my_pid));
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

#[test]
fn state_store_cleanup_removes_dead_pids() {
    let (store, _dir) = test_store();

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
fn cleanup_running_alongside_registration_keeps_new_agents() {
    let (_, dir) = test_store();
    let path = dir.path().join("state.json");
    let cleaner = {
        let path = path.clone();
        std::thread::spawn(move || {
            let store = StateStore::with_path(path).unwrap();
            for _ in 0..20 {
                store.cleanup_dead_agents().unwrap();
            }
        })
    };
    let store = StateStore::with_path(path).unwrap();
    for i in 0..20 {
        store
            .register_agent(agent(&i.to_string(), std::process::id()))
            .unwrap();
    }
    cleaner.join().unwrap();
    assert_eq!(store.list_agents().unwrap().len(), 20);
}

#[test]
fn a_corrupt_state_file_fails_once_and_is_kept_for_inspection() {
    let (store, dir) = test_store();
    std::fs::write(dir.path().join("state.json"), "{ broken").unwrap();
    let err = store.list_agents().unwrap_err().to_string();
    assert!(err.contains("Corrupt"), "{err}");
    assert!(dir.path().join("state.json.corrupt").exists());
    assert!(store.list_agents().unwrap().is_empty());
    store.register_agent(agent("fresh", 0)).unwrap();
    assert_eq!(store.list_agents().unwrap().len(), 1);
}
