//! ContainerRuntime's state-backed paths (list, inspect, stop, attach) for
//! agents another process holds, driven with plain child processes. Each
//! test has its own runtime root, so nothing touches ~/.qontain.

use qontain::runtime::process::ProcessIdentity;
use qontain::runtime::{ContainerRuntime, Runtime, RuntimePaths};
use qontain::state::{AgentState, StateStore};
use std::time::{Duration, Instant};

struct Fixture {
    runtime: ContainerRuntime,
    store: StateStore,
    _dir: tempfile::TempDir,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let paths = RuntimePaths::new(dir.path().join(".qontain"));
    Fixture {
        runtime: ContainerRuntime::with_paths(paths.clone()).unwrap(),
        store: StateStore::with_path(paths.state_file()).unwrap(),
        _dir: dir,
    }
}

fn sleeper(secs: &str) -> std::process::Child {
    std::process::Command::new("sleep")
        .arg(secs)
        .spawn()
        .unwrap()
}

fn native(id: &str, name: &str, pid: u32) -> AgentState {
    AgentState {
        id: id.into(),
        name: name.into(),
        image: "img:latest".into(),
        pid,
        pid_start_time: ProcessIdentity::capture(pid).start_time,
        ports: vec![(18082, 8080)],
        started_at: "0".into(),
        isolation: "native".into(),
        container_ip: Some("10.200.1.2".into()),
        ..Default::default()
    }
}

#[tokio::test]
async fn a_recorded_agent_is_listed_inspected_and_stopped_promptly() {
    let f = fixture();
    let mut child = sleeper("30");
    f.store
        .register_agent(native("state-agent-id", "state-agent", child.id()))
        .unwrap();

    let agents = f.runtime.list_agents(false).await.unwrap();
    assert_eq!(agents.len(), 1);
    assert_eq!(agents[0].name, "state-agent");
    assert_eq!(agents[0].status, "running");
    assert_eq!(agents[0].ports[0].host_port, 18082);

    let info = f.runtime.inspect("state-agent").await.unwrap();
    assert_eq!(info.id, "state-agent-id");
    assert_eq!(info.status, "running");
    assert_eq!(info.ports[0].container_port, 8080);

    // SIGTERM ends it at once; it stays a zombie (this test is its parent
    // and has not reaped it), which must not hold stop for the grace period.
    let started = Instant::now();
    f.runtime.stop_agent("state-agent", false, 5).await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    assert!(f.runtime.list_agents(true).await.unwrap().is_empty());
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGTERM));
}

#[tokio::test]
async fn unknown_agents_are_errors() {
    let f = fixture();
    assert!(f.runtime.stop_agent("ghost", false, 5).await.is_err());
    assert!(f.runtime.inspect("ghost").await.is_err());
    assert!(f.runtime.agent_state("ghost").unwrap().is_none());
    assert!(!f.runtime.is_agent_running("ghost").await.unwrap());
}

#[tokio::test]
async fn force_stop_kills() {
    let f = fixture();
    let mut child = sleeper("30");
    f.store
        .register_agent(native("force-kill-id", "force-kill-agent", child.id()))
        .unwrap();
    f.runtime
        .stop_agent("force-kill-agent", true, 5)
        .await
        .unwrap();
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_recycled_pid_is_neither_running_nor_signalled() {
    let f = fixture();
    let mut bystander = sleeper("30");
    let mut agent = native("old-id", "old-agent", bystander.id());
    agent.pid_start_time = agent.pid_start_time.map(|t| t.saturating_sub(1));
    f.store.register_agent(agent).unwrap();

    assert!(!f.runtime.is_agent_running("old-agent").await.unwrap());
    f.runtime.stop_agent("old-agent", true, 0).await.unwrap();
    assert!(
        bystander.try_wait().unwrap().is_none(),
        "stop killed an unrelated process that reused the agent's pid"
    );
    bystander.kill().unwrap();
    bystander.wait().unwrap();
}

#[tokio::test]
async fn attach_returns_once_the_agent_is_gone() {
    let f = fixture();
    let mut child = std::process::Command::new("sleep")
        .arg("0.2")
        .spawn()
        .unwrap();
    f.store
        .register_agent(native("attach-id", "attach-agent", child.id()))
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), f.runtime.attach("attach-id"))
        .await
        .expect("attach should return when the agent exits")
        .unwrap();
    child.wait().unwrap();

    tokio::time::timeout(Duration::from_secs(2), f.runtime.attach("never-existed"))
        .await
        .expect("attach should not wait for an unknown agent")
        .unwrap();
}

#[tokio::test]
async fn a_docker_agent_without_a_daemon_is_not_running() {
    let f = fixture();
    f.store
        .register_agent(AgentState {
            id: "external-id".into(),
            name: "external-agent".into(),
            isolation: "docker".into(),
            ..Default::default()
        })
        .unwrap();
    let record = f.runtime.agent_state("external-agent").unwrap().unwrap();
    assert_eq!(record.id, "external-id");
    assert!(!f.runtime.is_agent_running("external-agent").await.unwrap());
    // Its status cannot be asked, so it is only listed with --all.
    assert!(f.runtime.list_agents(false).await.unwrap().is_empty());
    assert_eq!(
        f.runtime.list_agents(true).await.unwrap()[0].status,
        "unknown"
    );
}

#[tokio::test]
async fn stopped_agents_are_listed_only_on_request() {
    let f = fixture();
    let mut dead = native("dead-id", "dead", u32::MAX - 1);
    dead.pid_start_time = None;
    f.store.register_agent(dead).unwrap();
    assert!(f.runtime.list_agents(false).await.unwrap().is_empty());
    let all = f.runtime.list_agents(true).await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].status, "exited");
    // Listing is a read: the record is still there.
    assert!(f.runtime.agent_state("dead").unwrap().is_some());
}
