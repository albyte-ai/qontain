use super::*;
use rstest::rstest;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const DEADLINE: Duration = Duration::from_secs(5);

#[derive(Default)]
struct Log(Mutex<Vec<String>>);

impl Log {
    fn push(&self, event: impl Into<String>) {
        self.0.lock().unwrap().push(event.into());
    }
    fn events(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

struct FakeDocker(Arc<Log>);

#[async_trait]
impl DockerCleanup for FakeDocker {
    async fn remove_container(&self, container: &str) {
        self.0.push(format!("container {container}"));
    }
    async fn remove_network(&self, network: &str) {
        self.0.push(format!("network {network}"));
    }
}

struct Released(Arc<Log>, &'static str);

impl Drop for Released {
    fn drop(&mut self) {
        self.0.push(self.1);
    }
}

const TEARDOWN_ORDER: [&str; 6] = [
    "container c1",
    "ports",
    "listener",
    "firewall guard",
    "firewall",
    "network qontain-w",
];

fn armed_guard(log: &Arc<Log>) -> DockerAgentGuard {
    crate::runtime::testing::trace_everything();
    let mut guard = DockerAgentGuard::new(Arc::new(FakeDocker(log.clone())));
    guard.parts = DockerParts {
        container: Some("c1".into()),
        network: Some("qontain-w".into()),
        ports: Some(Box::new(Released(log.clone(), "ports"))),
        listener: Some(Box::new(Released(log.clone(), "listener"))),
        firewall_guard: Some(Box::new(Released(log.clone(), "firewall guard"))),
        firewall: Some(Box::new(Released(log.clone(), "firewall"))),
    };
    guard
}

#[tokio::test]
async fn teardown_removes_the_container_before_the_firewall_and_the_network_last() {
    let log = Arc::new(Log::default());
    armed_guard(&log).teardown().await;
    assert_eq!(log.events(), TEARDOWN_ORDER);
}

#[rstest]
#[case::only_the_guard(true, false, "firewall guard")]
#[case::only_the_rules(false, true, "firewall")]
#[tokio::test]
async fn a_lone_firewall_part_is_released_before_the_network_goes(
    #[case] guard: bool,
    #[case] rules: bool,
    #[case] released: &'static str,
) {
    let log = Arc::new(Log::default());
    let firewall_part =
        || -> Option<Box<dyn Send>> { Some(Box::new(Released(log.clone(), released))) };
    DockerParts {
        container: Some("c1".into()),
        network: Some("qontain-w".into()),
        firewall_guard: guard.then(firewall_part).flatten(),
        firewall: rules.then(firewall_part).flatten(),
        ..Default::default()
    }
    .teardown(&FakeDocker(log.clone()))
    .await;
    assert_eq!(
        log.events(),
        ["container c1", released, "network qontain-w"]
    );
}

#[tokio::test]
async fn a_defused_guard_leaves_the_agent_running() {
    let log = Arc::new(Log::default());
    let parts = armed_guard(&log).defuse();
    tokio::task::yield_now().await;
    assert!(log.events().is_empty(), "{:?}", log.events());
    parts.teardown(&FakeDocker(log.clone())).await;
    assert_eq!(log.events(), TEARDOWN_ORDER);
}

#[tokio::test]
async fn an_abandoned_start_is_still_torn_down_in_order() {
    let log = Arc::new(Log::default());
    drop(armed_guard(&log));
    let deadline = Instant::now() + DEADLINE;
    while log.events().len() < TEARDOWN_ORDER.len() {
        assert!(Instant::now() < deadline, "{:?}", log.events());
        tokio::task::yield_now().await;
    }
    assert_eq!(log.events(), TEARDOWN_ORDER);
}

#[test]
fn an_abandoned_start_outside_a_runtime_is_left_for_kill_all() {
    let log = Arc::new(Log::default());
    drop(armed_guard(&log));
    assert_eq!(
        log.events(),
        ["ports", "listener", "firewall guard", "firewall"],
        "what needs no daemon is still released"
    );
}

#[tokio::test]
async fn an_agent_started_elsewhere_loses_its_container_and_its_network() {
    let log = Arc::new(Log::default());
    DockerParts::created_for("abc123", "worker")
        .teardown(&FakeDocker(log.clone()))
        .await;
    assert_eq!(log.events(), ["container abc123", "network qontain-worker"]);
}

#[rstest]
#[case::brokered_on_linux(true, true, false, Some(Egress::Lockdown))]
#[case::brokered_on_linux_even_if_open_is_allowed(true, true, true, Some(Egress::Lockdown))]
#[case::unbrokered(true, false, false, Some(Egress::Unbrokered))]
#[case::unbrokered_elsewhere(false, false, false, Some(Egress::Unbrokered))]
#[case::brokered_elsewhere_with_the_opt_in(false, true, true, Some(Egress::Open))]
#[case::brokered_elsewhere_without_it(false, true, false, None)]
fn brokered_docker_agents_need_closed_egress_or_an_explicit_opt_in(
    #[case] linux: bool,
    #[case] brokered: bool,
    #[case] allow_open: bool,
    #[case] expected: Option<Egress>,
) {
    match (egress(linux, brokered, allow_open), expected) {
        (Ok(egress), Some(expected)) => assert_eq!(egress, expected),
        (Err(e), None) => assert!(e.to_string().contains(ALLOW_DOCKER_EGRESS_ENV), "{e}"),
        (got, expected) => panic!("{got:?}, expected {expected:?}"),
    }
}

#[rstest]
#[case::no_tag("python", "python:latest")]
#[case::tagged("python:3.12-slim", "python:3.12-slim")]
#[case::registry_port_without_tag("registry:5000/team/app", "registry:5000/team/app:latest")]
#[case::registry_port_with_tag("registry:5000/team/app:v2", "registry:5000/team/app:v2")]
#[case::digest("app@sha256:0123", "app@sha256:0123")]
#[case::path_without_tag("ghcr.io/org/app", "ghcr.io/org/app:latest")]
fn an_image_without_a_tag_or_digest_gets_latest(#[case] base: &str, #[case] reference: &str) {
    assert_eq!(image_reference(base), reference);
}

fn spec(extra: &str) -> AgentSpec {
    crate::runtime::testing::trace_everything();
    AgentSpec::parse(&format!(
        "name: a\nversion: \"1\"\nruntime:\n  base: busybox\n  isolation: container\n  \
         resources: {{memory: 256m, cpus: 1.5}}\nmodel: none\n{extra}"
    ))
    .unwrap()
}

fn ports() -> Vec<PortMapping> {
    vec![PortMapping::parse("8080:80").unwrap()]
}

#[test]
fn the_container_runs_the_spec_with_its_limits_and_volumes() {
    let dir = tempfile::tempdir().unwrap();
    let spec = spec(&format!(
        "entrypoint: /run.sh\nvolumes: [\"{}:/data:ro\"]\n",
        dir.path().display()
    ));
    let config = container_config(
        &spec,
        "worker",
        &ports(),
        Egress::Unbrokered,
        Some("user-net".into()),
        vec!["A=1".into()],
    )
    .unwrap();
    assert_eq!(config.name, "worker");
    assert_eq!(config.image, "busybox:latest");
    assert_eq!(config.command, ["/run.sh"]);
    assert_eq!(config.env, ["A=1"]);
    assert_eq!(config.memory_bytes, Some(256 * 1024 * 1024));
    assert_eq!(config.cpu_quota, Some(150_000));
    assert_eq!(config.network_mode.as_deref(), Some("user-net"));
    assert_eq!(config.volumes.len(), 1);
    assert_eq!(
        config.volumes[0].host_path,
        dir.path().display().to_string()
    );
    assert_eq!(config.volumes[0].container_path, "/data");
    assert!(config.volumes[0].read_only);
}

#[test]
fn an_empty_entrypoint_runs_the_images_own_command() {
    let mut spec = spec("entrypoint: a\n");
    spec.entrypoint.clear();
    let config = container_config(&spec, "a", &[], Egress::Unbrokered, None, vec![]).unwrap();
    assert!(config.command.is_empty());
}

#[rstest]
#[case::unbrokered(Egress::Unbrokered, true, false)]
#[case::locked_down(Egress::Lockdown, false, false)]
#[case::open(Egress::Open, true, true)]
fn docker_publishes_ports_except_on_an_internal_network(
    #[case] egress: Egress,
    #[case] docker_publishes: bool,
    #[case] reaches_the_host_by_name: bool,
) {
    let config = container_config(
        &spec("entrypoint: a\n"),
        "a",
        &ports(),
        egress,
        None,
        vec![],
    )
    .unwrap();
    assert_eq!(!config.ports.is_empty(), docker_publishes);
    if docker_publishes {
        assert_eq!(
            (config.ports[0].host_port, config.ports[0].container_port),
            (8080, 80)
        );
        assert_eq!(config.ports[0].protocol, "tcp");
    }
    assert_eq!(
        config.extra_hosts,
        reaches_the_host_by_name
            .then(|| HOST_GATEWAY_ENTRY.to_string())
            .into_iter()
            .collect::<Vec<_>>()
    );
}

#[test]
fn a_bad_volume_fails_the_plan() {
    let mut spec = spec("entrypoint: a\n");
    spec.volumes = vec!["/tmp:relative".into()];
    let err = container_config(&spec, "a", &[], Egress::Unbrokered, None, vec![]).unwrap_err();
    assert!(err.to_string().contains("must be absolute"), "{err}");
}

/// A daemon that answers `state` with `inspected` and lists `running`, or
/// fails either when it is `None`.
struct FakeStatus {
    inspected: Option<&'static str>,
    running: Option<Vec<&'static str>>,
}

#[async_trait]
impl ContainerStatus for FakeStatus {
    async fn state(&self, _container: &str) -> Result<String> {
        self.inspected.map(String::from).context("cannot inspect")
    }

    async fn running_ids(&self) -> Result<Vec<String>> {
        let running = self.running.as_ref().context("cannot list")?;
        Ok(running.iter().map(|id| id.to_string()).collect())
    }
}

#[rstest]
#[case::inspected_running(Some("Running"), None, Some(true))]
#[case::inspected_exited(Some("Exited"), Some(vec!["c1"]), Some(false))]
#[case::inspect_failed_but_listed(None, Some(vec!["c0", "c1"]), Some(true))]
#[case::inspect_failed_and_not_listed(None, Some(vec!["c0"]), Some(false))]
#[case::the_daemon_cannot_be_asked(None, None, None)]
#[tokio::test]
async fn a_docker_agent_is_exited_only_when_the_daemon_says_so(
    #[case] inspected: Option<&'static str>,
    #[case] running: Option<Vec<&'static str>>,
    #[case] expected: Option<bool>,
) {
    let docker = FakeStatus { inspected, running };
    assert_eq!(is_running(&docker, "c1").await, expected);
}
