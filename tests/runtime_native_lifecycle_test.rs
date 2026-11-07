use qontain::runtime::container::{ContainerRuntime, Runtime, StartConfig};
use qontain::spec::AgentSpec;
use qontain::state::{AgentState, StateStore};

fn agent_spec(name: &str) -> AgentSpec {
    AgentSpec::parse(&format!(
        r#"
name: {name}
version: "1.0"
runtime:
  base: python:3.12-slim
  isolation: container
model: none
entrypoint: agent.py
"#
    ))
    .unwrap()
}

/// One sequential lifecycle test: env vars (HOME, QONTAIN_MOCK_RUNTIME) are
/// process-global, so all ContainerRuntime interactions live in a single test
/// to avoid races between parallel tests.
#[tokio::test]
async fn container_runtime_lifecycle_with_mock_native_backend() {
    let home = tempfile::tempdir().unwrap();
    unsafe {
        std::env::set_var("HOME", home.path());
        std::env::set_var("QONTAIN_MOCK_RUNTIME", "1");
    }

    let runtime = ContainerRuntime::new().await.unwrap();

    // start_agent in mock mode returns an id without touching the kernel
    let config = StartConfig {
        name: "lifecycle-agent".into(),
        ports: vec!["18081:8080".into()],
        env: vec!["ROLE=test".into()],
        network: None,
        detach: true,
        broker_port: None,
        broker: None,
    };
    let id = runtime
        .start_agent(&agent_spec("lifecycle-agent"), &config)
        .await
        .unwrap();
    assert!(!id.is_empty());

    // Nothing was registered in state (mock short-circuits), so listing is empty
    let agents = runtime.list_agents(false).await.unwrap();
    assert!(agents.is_empty());

    // Register a live process directly in state to exercise the state-backed paths
    let store = StateStore::with_path(home.path().join(".qontain").join("state.json")).unwrap();
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    store
        .register_agent(AgentState {
            id: "state-agent-id".into(),
            name: "state-agent".into(),
            image: "img:latest".into(),
            pid: child.id(),
            ports: vec![(18082, 8080)],
            started_at: "0".into(),
            isolation: "native".into(),
            cgroup_path: None,
            container_ip: Some("10.200.1.2".into()),
        })
        .unwrap();

    // list_agents surfaces the state-registered agent as running
    let agents = runtime.list_agents(false).await.unwrap();
    assert_eq!(agents.len(), 1);
    assert_eq!(agents[0].name, "state-agent");
    assert_eq!(agents[0].status, "running");
    assert_eq!(agents[0].ports.len(), 1);
    assert_eq!(agents[0].ports[0].host_port, 18082);

    // inspect by name resolves through state
    let info = runtime.inspect("state-agent").await.unwrap();
    assert_eq!(info.id, "state-agent-id");
    assert_eq!(info.status, "running");
    assert_eq!(info.ports[0].container_port, 8080);

    // stop_agent sends SIGTERM and removes from state
    runtime.stop_agent("state-agent", false, 5).await.unwrap();
    let agents = runtime.list_agents(false).await.unwrap();
    assert!(agents.is_empty());

    // stopping an unknown agent errors
    assert!(runtime.stop_agent("ghost", false, 5).await.is_err());

    // inspect with nothing registered errors
    assert!(runtime.inspect("ghost").await.is_err());

    // logs path without docker prints the placeholder and succeeds
    assert!(
        runtime
            .logs("state-agent", false, "100", false)
            .await
            .is_ok()
    );

    let _ = child.kill();
    let _ = child.wait();

    // --- force-stop path: SIGKILL a registered agent ---
    let mut child2 = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    store
        .register_agent(AgentState {
            id: "force-kill-id".into(),
            name: "force-kill-agent".into(),
            image: "img:latest".into(),
            pid: child2.id(),
            ports: vec![],
            started_at: "0".into(),
            isolation: "native".into(),
            cgroup_path: None,
            container_ip: None,
        })
        .unwrap();

    runtime
        .stop_agent("force-kill-agent", true, 5)
        .await
        .unwrap();

    let status = child2.wait().unwrap();
    assert!(!status.success());

    // --- microvm without the krun feature/KVM falls back to native (mock) ---
    let microvm_spec = AgentSpec::parse(
        r#"
name: vm-agent
version: "1.0"
runtime:
  base: python:3.12-slim
  isolation: microvm
model: none
entrypoint: agent.py
"#,
    )
    .unwrap();
    let vm_config = StartConfig {
        name: "vm-agent".into(),
        ..config.clone()
    };
    assert!(
        !runtime
            .start_agent(&microvm_spec, &vm_config)
            .await
            .unwrap()
            .is_empty()
    );

    // --- attach returns on its own once the agent is gone ---
    let mut child3 = std::process::Command::new("sleep")
        .arg("1")
        .spawn()
        .unwrap();
    store
        .register_agent(AgentState {
            id: "attach-id".into(),
            name: "attach-agent".into(),
            image: "img:latest".into(),
            pid: child3.id(),
            ports: vec![],
            started_at: "0".into(),
            isolation: "native".into(),
            cgroup_path: None,
            container_ip: None,
        })
        .unwrap();
    let reaper = std::thread::spawn(move || child3.wait());
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        runtime.attach("attach-id"),
    )
    .await
    .expect("attach should return when the agent exits")
    .unwrap();
    reaper.join().unwrap().unwrap();

    // agent_state exposes the raw record; pid 0 (externally managed) agents
    // are not running unless their manager says so
    store
        .register_agent(AgentState {
            id: "external-id".into(),
            name: "external-agent".into(),
            image: "img:latest".into(),
            pid: 0,
            ports: vec![],
            started_at: "0".into(),
            isolation: "docker".into(),
            cgroup_path: None,
            container_ip: None,
        })
        .unwrap();
    let record = runtime.agent_state("external-agent").unwrap().unwrap();
    assert_eq!(record.id, "external-id");
    assert!(!runtime.is_agent_running("external-agent").await.unwrap());
    assert!(runtime.agent_state("never-existed").unwrap().is_none());

    // a new runtime prunes dead native/microvm agents left by a crashed run
    for (id, isolation) in [("dead-native", "native"), ("dead-vm", "microvm")] {
        store
            .register_agent(AgentState {
                id: id.into(),
                name: id.into(),
                image: "img:latest".into(),
                pid: u32::MAX - 1,
                ports: vec![],
                started_at: "0".into(),
                isolation: isolation.into(),
                cgroup_path: None,
                container_ip: None,
            })
            .unwrap();
    }
    let reconciled = ContainerRuntime::new().await.unwrap();
    assert!(reconciled.agent_state("dead-native").unwrap().is_none());
    assert!(reconciled.agent_state("dead-vm").unwrap().is_none());

    // attach to an agent that was never registered returns immediately
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        runtime.attach("never-existed"),
    )
    .await
    .expect("attach should not wait for an unknown agent")
    .unwrap();
}
