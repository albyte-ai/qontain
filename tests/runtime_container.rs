//! `ContainerRuntime` (`src/runtime/container.rs`): list, inspect, stop and
//! attach for agents on record, driven with plain child processes; and,
//! with the docker feature and a daemon, docker agents end to end. HOME
//! points at a temporary directory for this whole binary.

#[path = "common/runtime.rs"]
mod runtime_fixtures;

use qontain::runtime::process::ProcessIdentity;
use qontain::runtime::{ContainerRuntime, Runtime, RuntimePaths};
use qontain::state::{AgentState, StateStore};
use runtime_fixtures::sleeper;
use std::os::unix::process::ExitStatusExt;
use std::time::{Duration, Instant};

/// Well under `GRACE_SECS`: a stop that waited out the grace period took too long.
const PROMPT: Duration = Duration::from_secs(10);
const GRACE_SECS: u64 = 30;
/// A process that runs as root, which an unprivileged test may not signal.
const INIT_PID: u32 = 1;

struct Fixture {
    runtime: ContainerRuntime,
    store: StateStore,
    _dir: tempfile::TempDir,
}

fn fixture() -> Fixture {
    runtime_fixtures::trace_everything();
    let dir = tempfile::tempdir().unwrap();
    let paths = RuntimePaths::new(dir.path().join(".qontain"));
    Fixture {
        runtime: ContainerRuntime::with_paths(paths.clone()).unwrap(),
        store: StateStore::with_path(paths.state_file()).unwrap(),
        _dir: dir,
    }
}

/// Whether `pid` ignores SIGTERM, from the `SigIgn` mask in its status.
fn ignores_sigterm(pid: u32) -> bool {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    status
        .lines()
        .find_map(|l| l.strip_prefix("SigIgn:"))
        .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        .is_some_and(|mask| mask & (1 << (libc::SIGTERM - 1)) != 0)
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
    assert_eq!(
        f.runtime
            .agent_state("state-agent")
            .unwrap()
            .unwrap()
            .container_ip
            .as_deref(),
        Some("10.200.1.2")
    );

    // SIGTERM ends it at once; it stays a zombie (this test is its parent
    // and has not reaped it), which must not hold stop for the grace period.
    let started = Instant::now();
    f.runtime
        .stop_agent("state-agent", false, GRACE_SECS)
        .await
        .unwrap();
    assert!(started.elapsed() < PROMPT, "{:?}", started.elapsed());
    assert!(f.runtime.list_agents(true).await.unwrap().is_empty());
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
    assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
}

#[tokio::test]
async fn an_agent_that_ignores_sigterm_is_killed_after_the_grace_period() {
    let f = fixture();
    let mut child = std::process::Command::new("sh")
        .args(["-c", "trap '' TERM; while :; do sleep 1; done"])
        .spawn()
        .unwrap();
    let deadline = Instant::now() + runtime_fixtures::DEADLINE;
    while !ignores_sigterm(child.id()) {
        assert!(Instant::now() < deadline, "the trap was never set");
        tokio::task::yield_now().await;
    }
    f.store
        .register_agent(AgentState {
            // A cgroup that is gone: the kill falls back to the process.
            cgroup_path: Some(format!(
                "/sys/fs/cgroup/qontain/qontain-test-{}",
                child.id()
            )),
            ..native("stubborn-id", "stubborn", child.id())
        })
        .unwrap();
    f.runtime.stop_agent("stubborn", false, 0).await.unwrap();
    assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
}

#[tokio::test]
async fn an_agent_that_cannot_be_signalled_is_reported_and_kept_on_record() {
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let f = fixture();
    f.store
        .register_agent(native("init-id", "init", INIT_PID))
        .unwrap();
    let err = f
        .runtime
        .stop_agent("init", true, 0)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("could not be stopped"), "{err}");
    assert!(f.runtime.agent_state("init").unwrap().is_some());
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
    let mut child = sleeper("0.2");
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
async fn a_docker_agent_without_a_daemon_is_not_running_and_is_kept_on_record() {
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
    assert!(
        f.runtime
            .stop_agent("external-agent", true, 0)
            .await
            .is_err()
    );
    assert!(f.runtime.agent_state("external-agent").unwrap().is_some());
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

fn spec(isolation: &str) -> qontain::spec::AgentSpec {
    qontain::spec::AgentSpec::parse(&format!(
        "name: a\nversion: \"1\"\nruntime:\n  base: {}\n  isolation: {isolation}\n\
         model: none\nentrypoint: /a\n",
        runtime_fixtures::busybox_image()
    ))
    .unwrap()
}

fn config(name: &str) -> qontain::runtime::StartConfig {
    qontain::runtime::StartConfig {
        name: name.into(),
        ports: vec![],
        env: vec![],
        network: None,
        broker: None,
        reset_usage: None,
    }
}

#[tokio::test]
async fn the_mock_runtime_starts_nothing_and_records_nothing() {
    let f = fixture();
    let _env = runtime_fixtures::env_lock().await;
    let _mock = runtime_fixtures::EnvVar::set("QONTAIN_MOCK_RUNTIME", Some("1"));
    let id = f
        .runtime
        .start_agent(&spec("microvm"), &config("mocked"))
        .await
        .unwrap();
    assert!(uuid::Uuid::parse_str(&id).is_ok(), "{id}");
    assert!(f.runtime.agent_state("mocked").unwrap().is_none());
}

/// An allowed downgrade runs a microVM agent in the native sandbox, which
/// without root is refused in turn.
#[tokio::test]
async fn a_microvm_runs_with_namespace_isolation_only_when_allowed() {
    let f = fixture();
    let _env = runtime_fixtures::env_lock().await;
    let _downgrade = runtime_fixtures::EnvVar::set("QONTAIN_ALLOW_ISOLATION_DOWNGRADE", Some("1"));
    let err = f
        .runtime
        .start_agent(&spec("microvm"), &config("downgraded"))
        .await
        .unwrap_err();
    if !nix::unistd::geteuid().is_root() {
        assert!(err.to_string().contains("need root"), "{err}");
    }
    assert!(f.runtime.agent_state("downgraded").unwrap().is_none());
}

#[cfg(feature = "docker")]
mod docker {
    //! Docker agents through the runtime, against the host's daemon;
    //! skipped (with a note) where there is none.

    use super::*;
    use qontain::runtime::StartConfig;
    use qontain::runtime::broker_session::BrokerSession;
    use qontain::spec::AgentSpec;
    use qontain_docker::{DockerBackend, DockerContainerConfig};
    use runtime_fixtures::{EnvVar, env_lock, isolated_home, unique_name};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn daemon() -> Option<DockerBackend> {
        let docker = DockerBackend::connect().await.ok();
        if docker.is_none() {
            eprintln!("SKIP: no docker daemon");
        }
        docker
    }

    fn sleeping(name: &str, network: Option<String>) -> DockerContainerConfig {
        DockerContainerConfig {
            name: name.to_string(),
            image: runtime_fixtures::busybox_image(),
            command: vec!["sleep".into(), "300".into()],
            env: vec![],
            ports: vec![],
            volumes: vec![],
            memory_bytes: Some(64 * 1024 * 1024),
            cpu_quota: None,
            network_mode: network,
            extra_hosts: vec![],
        }
    }

    fn record(id: &str, name: &str) -> AgentState {
        AgentState {
            id: id.into(),
            name: name.into(),
            image: runtime_fixtures::busybox_image(),
            isolation: "docker".into(),
            ..Default::default()
        }
    }

    /// A runtime connected to the daemon, over the isolated HOME's state.
    async fn runtime() -> (ContainerRuntime, StateStore) {
        let home = isolated_home();
        let runtime = ContainerRuntime::new().await.unwrap();
        let store = StateStore::with_path(home.join(".qontain").join("state.json")).unwrap();
        (runtime, store)
    }

    async fn is_listed(docker: &DockerBackend, name: &str) -> bool {
        docker
            .list_running("")
            .await
            .unwrap()
            .iter()
            .any(|c| c.name == name)
    }

    /// Removes the test's containers and networks when dropped, so a failed
    /// assertion leaves nothing on the host for later runs (or `qontain
    /// ps`) to find.
    struct Leftovers {
        containers: Vec<String>,
        networks: Vec<String>,
    }

    impl Leftovers {
        fn of(containers: &[&str], networks: &[&str]) -> Self {
            Self {
                containers: containers.iter().map(|c| c.to_string()).collect(),
                networks: networks.iter().map(|n| n.to_string()).collect(),
            }
        }
    }

    impl Drop for Leftovers {
        fn drop(&mut self) {
            for container in &self.containers {
                let _ = std::process::Command::new("docker")
                    .args(["rm", "-f", container])
                    .output();
            }
            for network in &self.networks {
                let _ = std::process::Command::new("docker")
                    .args(["network", "rm", network])
                    .output();
            }
        }
    }

    /// Whether the daemon stops listing `name` as running within the
    /// deadline.
    async fn stops_running(docker: &DockerBackend, name: &str) -> bool {
        let deadline = Instant::now() + runtime_fixtures::DEADLINE;
        while is_listed(docker, name).await {
            if Instant::now() > deadline {
                return false;
            }
            tokio::task::yield_now().await;
        }
        true
    }

    /// kill-all's path: a force stop through the runtime removes the
    /// container and its per-agent network, not just the record.
    #[tokio::test]
    async fn a_force_stop_removes_the_container_and_its_network() {
        let _state = env_lock().await;
        let Some(docker) = daemon().await else {
            return;
        };
        let name = unique_name("qontain-it-killall");
        let _leftovers = Leftovers::of(&[&name], &[&format!("qontain-{name}")]);
        let network = docker.create_agent_network(&name, false).await.unwrap();
        let running = docker
            .create_and_start(&sleeping(&name, Some(network.clone())))
            .await
            .unwrap();
        let (runtime, store) = runtime().await;
        store.register_agent(record(&running.id, &name)).unwrap();

        runtime.stop_agent(&running.id, true, 0).await.unwrap();
        assert!(
            stops_running(&docker, &name).await,
            "the container still runs"
        );
        assert!(
            docker.remove_network(&network).await.is_err(),
            "the network {network} was left behind"
        );
        assert!(store.get_agent(&running.id).unwrap().is_none());
    }

    #[tokio::test]
    async fn a_docker_agent_on_record_is_running_until_its_container_is_gone() {
        let _state = env_lock().await;
        let Some(docker) = daemon().await else {
            return;
        };
        let name = unique_name("qontain-it-liveness");
        let _leftovers = Leftovers::of(&[&name], &[]);
        let running = docker
            .create_and_start(&sleeping(&name, None))
            .await
            .unwrap();
        let (runtime, store) = runtime().await;
        store.register_agent(record(&running.id, &name)).unwrap();
        assert!(runtime.is_agent_running(&name).await.unwrap());
        assert_eq!(runtime.inspect(&name).await.unwrap().status, "running");

        docker.remove(&running.id, true).await.unwrap();
        assert!(!runtime.is_agent_running(&name).await.unwrap());
        assert_eq!(
            runtime.inspect(&name).await.unwrap().status,
            "stopped",
            "a container the daemon says is gone has exited, not unknown"
        );
        store.remove_agent(&running.id).unwrap();
    }

    /// Containers qontain started but has no record of (another HOME, a
    /// lost state file) are still listed, and only those.
    #[tokio::test]
    async fn containers_qontain_created_are_listed_even_without_a_record() {
        let _state = env_lock().await;
        let Some(docker) = daemon().await else {
            return;
        };
        let name = unique_name("qontain-it-unrecorded");
        let foreign = unique_name("qontain-it-foreign-listed");
        let _leftovers = Leftovers::of(&[&name, &foreign], &[]);
        let running = docker
            .create_and_start(&sleeping(&name, None))
            .await
            .unwrap();
        let client = bollard::Docker::connect_with_local_defaults().unwrap();
        client
            .create_container(
                Some(
                    bollard::query_parameters::CreateContainerOptionsBuilder::new()
                        .name(&foreign)
                        .build(),
                ),
                bollard::models::ContainerCreateBody {
                    image: Some(runtime_fixtures::busybox_image()),
                    cmd: Some(vec!["sleep".to_string(), "300".to_string()]),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        client.start_container(&foreign, None).await.unwrap();
        let (runtime, _store) = runtime().await;
        let listed = runtime.list_agents(false).await.unwrap();
        let _ = docker.remove(&foreign, true).await;
        let ours = listed.iter().find(|a| a.name == name);
        assert_eq!(ours.map(|a| a.id.as_str()), Some(running.id.as_str()));
        assert!(
            !listed.iter().any(|a| a.name == foreign),
            "a container qontain did not create was listed"
        );
        let logs = runtime.container_logs(&name, 10).await.unwrap();
        assert!(logs.is_empty(), "{logs:?}");
        runtime.stop_agent(&name, false, 1).await.unwrap();
        assert!(
            stops_running(&docker, &name).await,
            "the container still runs"
        );
        let _ = docker.remove(&running.id, true).await;
    }

    /// A brokered docker agent without root: an internal network, the
    /// broker on its gateway, ports published by qontain on loopback.
    #[tokio::test]
    async fn a_brokered_docker_agent_reaches_the_broker_only_and_publishes_on_loopback() {
        let Some(docker) = daemon().await else {
            return;
        };
        if nix::unistd::geteuid().is_root() {
            eprintln!("SKIP: as root the host firewall test covers this");
            return;
        }
        isolated_home();
        let _env = env_lock().await;
        let _token = EnvVar::set("QONTAIN_BROKER_TOKEN", Some("t0ken"));
        let name = unique_name("qontain-it-brokered");
        let _leftovers = Leftovers::of(&[&name], &[&format!("qontain-{name}")]);
        let site = tempfile::tempdir().unwrap();
        std::fs::write(site.path().join("index.html"), "served").unwrap();
        std::fs::write(
            site.path().join("run.sh"),
            "#!/bin/sh\nexec httpd -f -p 8080 -h /site\n",
        )
        .unwrap();
        for path in [site.path().to_path_buf(), site.path().join("run.sh")] {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let host_port = runtime_fixtures::free_port();
        let spec = AgentSpec::parse(&format!(
            "name: {name}\nversion: \"1\"\nruntime:\n  base: {}\n  isolation: container\n\
             model: none\nvolumes: [\"{}:/site:ro\"]\nentrypoint: /site/run.sh\n",
            runtime_fixtures::busybox_image(),
            site.path().display()
        ))
        .unwrap();
        let session = BrokerSession::start_for_run().await.unwrap();
        let (runtime, _store) = runtime().await;
        let config = StartConfig {
            name: name.clone(),
            ports: vec![format!("{host_port}:8080")],
            env: vec!["MODE=test".into()],
            network: None,
            broker: Some(session.handle()),
            reset_usage: None,
        };
        let id = runtime.start_agent(&spec, &config).await.unwrap();
        let record = runtime.agent_state(&id).unwrap().unwrap();
        assert_eq!(record.pid, 0);
        assert_eq!(record.isolation, "docker");
        assert!(record.container_ip.is_some());
        assert_eq!(
            record.grants,
            Some(qontain::state::AgentGrants::of(&spec)),
            "inspect shows what the agent was started with"
        );

        let client = bollard::Docker::connect_with_local_defaults().unwrap();
        let inspected = client.inspect_container(&id, None).await.unwrap();
        let env = inspected.config.unwrap().env.unwrap_or_default();
        let network = format!("qontain-{name}");
        let gateway = docker.network_gateway(&network).await.unwrap().unwrap();
        let broker_url = format!("http://{gateway}:{}", session.port());
        assert!(
            env.contains(&format!("QONTAIN_BROKER={broker_url}")),
            "{env:?}"
        );
        assert!(env.contains(&"QONTAIN_BROKER_TOKEN=t0ken".to_string()));
        assert!(env.contains(&"MODE=test".to_string()));
        let internal = client
            .inspect_network(
                &network,
                None::<bollard::query_parameters::InspectNetworkOptions>,
            )
            .await
            .unwrap()
            .internal;
        assert_eq!(internal, Some(true), "the agent has a route out");
        let healthz = reqwest::get(format!("{broker_url}/healthz")).await.unwrap();
        assert_eq!(healthz.status(), 200, "the broker serves on the gateway");

        let deadline = Instant::now() + runtime_fixtures::DEADLINE;
        let page = loop {
            if let Ok(mut stream) = tokio::net::TcpStream::connect(("127.0.0.1", host_port)).await {
                stream
                    .write_all(b"GET /index.html HTTP/1.0\r\n\r\n")
                    .await
                    .unwrap();
                let mut page = String::new();
                let _ = stream.read_to_string(&mut page).await;
                if page.contains("served") {
                    break page;
                }
            }
            assert!(
                Instant::now() < deadline,
                "the published port never answered"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        assert!(
            page.starts_with("HTTP/1.") && page.contains(" 200 "),
            "{page}"
        );

        runtime.stop_agent(&id, false, 1).await.unwrap();
        assert!(
            stops_running(&docker, &name).await,
            "the container still runs"
        );
        assert!(
            docker.network_gateway(&network).await.is_err(),
            "network left"
        );
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", host_port))
                .await
                .is_err(),
            "the published port is still open"
        );
    }

    #[tokio::test]
    async fn a_docker_start_that_fails_leaves_no_network_or_record() {
        let Some(docker) = daemon().await else {
            return;
        };
        isolated_home();
        let _env = env_lock().await;
        let name = unique_name("qontain-it-nosuchimage");
        let _leftovers = Leftovers::of(&[&name], &[&format!("qontain-{name}")]);
        let spec = AgentSpec::parse(&format!(
            "name: {name}\nversion: \"1\"\nruntime:\n  base: 127.0.0.1:1/qontain/missing:1\n  \
             isolation: container\nmodel: none\nentrypoint: /x\n"
        ))
        .unwrap();
        let session = BrokerSession::start_for_run().await.unwrap();
        let (runtime, _store) = runtime().await;
        let config = StartConfig {
            name: name.clone(),
            ports: vec![],
            env: vec![],
            network: None,
            broker: Some(session.handle()),
            reset_usage: None,
        };
        assert!(runtime.start_agent(&spec, &config).await.is_err());
        assert!(runtime.agent_state(&name).unwrap().is_none());
        assert!(
            docker
                .network_gateway(&format!("qontain-{name}"))
                .await
                .is_err(),
            "the agent's network was left behind"
        );
    }
}
