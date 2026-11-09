//! Docker agents. On Linux a brokered agent gets an internal network (no
//! route out), the broker listens on that network's gateway, the one host
//! address the agent can reach, and host firewall rules keep it off every
//! other service on that address. Docker does not publish ports on
//! internal networks, so qontain publishes them itself.

#[cfg(target_os = "linux")]
pub(crate) mod host_firewall;

use crate::runtime::port_forward::PortForwarder;
use crate::runtime::{AbortOnDrop, StartConfig, agent_env};
use crate::spec::AgentSpec;
use crate::spec::agent::PortMapping;
use crate::state::AgentState;
use anyhow::Result;
use async_trait::async_trait;
use std::sync::Arc;

/// Opt-in to brokered docker agents where qontain cannot cut off their
/// direct egress (Docker Desktop on macOS runs containers in a VM).
pub const ALLOW_DOCKER_EGRESS_ENV: &str = "QONTAIN_ALLOW_DOCKER_EGRESS";

/// How a docker agent's network is set up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Egress {
    /// No broker: the requested network, docker's defaults.
    Unbrokered,
    /// Internal network, broker on its gateway, host firewall.
    Lockdown,
    /// Brokered, but the agent can also reach the internet directly.
    Open,
}

pub(crate) fn egress(linux: bool, brokered: bool, allow_open: bool) -> Result<Egress> {
    match (brokered, linux, allow_open) {
        (false, _, _) => Ok(Egress::Unbrokered),
        (true, true, _) => Ok(Egress::Lockdown),
        (true, false, true) => Ok(Egress::Open),
        (true, false, false) => anyhow::bail!(
            "on this host qontain cannot stop a docker agent from bypassing the egress broker \
             (Docker Desktop keeps its default route), so its budgets and allowlist would not \
             hold. Use isolation: microvm, or set {ALLOW_DOCKER_EGRESS_ENV}=1 to run it with \
             open egress anyway"
        ),
    }
}

/// The docker calls teardown needs; a trait so the teardown order is
/// testable without a daemon.
#[async_trait]
pub(crate) trait DockerCleanup: Send + Sync {
    /// Force-remove a container (by id or name), killing it if running.
    async fn remove_container(&self, container: &str);
    async fn remove_network(&self, network: &str);
}

#[async_trait]
impl DockerCleanup for qontain_docker::DockerBackend {
    async fn remove_container(&self, container: &str) {
        if let Err(e) = self.remove(container, true).await {
            tracing::debug!(container, error = %e, "container not removed");
        }
    }

    async fn remove_network(&self, network: &str) {
        if let Err(e) = qontain_docker::DockerBackend::remove_network(self, network).await {
            tracing::debug!(network, error = %e, "network not removed");
        }
    }
}

/// Everything a docker agent holds on the host. Torn down container first:
/// the firewall must stay until the container can no longer use the
/// network, and the network can only go once nothing is attached.
#[derive(Default)]
pub(crate) struct DockerParts {
    pub container: Option<String>,
    /// Only a network qontain created for the agent; never a user's.
    pub network: Option<String>,
    pub ports: Option<Box<dyn Send>>,
    pub listener: Option<Box<dyn Send>>,
    /// Keeps `firewall` installed; stopped before it is removed.
    pub firewall_guard: Option<Box<dyn Send>>,
    pub firewall: Option<Box<dyn Send>>,
}

impl DockerParts {
    pub(crate) async fn teardown(mut self, docker: &dyn DockerCleanup) {
        if let Some(container) = self.container.take() {
            docker.remove_container(&container).await;
        }
        drop(self.ports.take());
        drop(self.listener.take());
        let (firewall_guard, firewall) = (self.firewall_guard.take(), self.firewall.take());
        if firewall_guard.is_some() || firewall.is_some() {
            let _ = tokio::task::spawn_blocking(move || {
                drop(firewall_guard);
                drop(firewall);
            })
            .await;
        }
        if let Some(network) = self.network.take() {
            docker.remove_network(&network).await;
        }
    }
}

/// Tears a half-started docker agent down unless defused, which happens
/// only once the agent is registered.
pub(crate) struct DockerAgentGuard {
    docker: Arc<dyn DockerCleanup>,
    pub parts: DockerParts,
    armed: bool,
}

impl DockerAgentGuard {
    pub(crate) fn new(docker: Arc<dyn DockerCleanup>) -> Self {
        Self {
            docker,
            parts: DockerParts::default(),
            armed: true,
        }
    }

    pub(crate) async fn teardown(mut self) {
        self.armed = false;
        let parts = std::mem::take(&mut self.parts);
        parts.teardown(self.docker.as_ref()).await;
    }

    pub(crate) fn defuse(mut self) -> DockerParts {
        self.armed = false;
        std::mem::take(&mut self.parts)
    }
}

impl Drop for DockerAgentGuard {
    /// Reached only when the start future is dropped mid-way (Ctrl+C):
    /// the teardown can no longer be awaited, so it is spawned.
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let parts = std::mem::take(&mut self.parts);
        let docker = self.docker.clone();
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => drop(handle.spawn(async move { parts.teardown(docker.as_ref()).await })),
            Err(_) => tracing::warn!("docker agent abandoned mid-start; run `qontain kill-all`"),
        }
    }
}

/// Start a docker agent. On success the caller registers `state` and then
/// defuses the guard; on failure everything created is already removed.
pub(crate) async fn start(
    docker: &qontain_docker::DockerBackend,
    spec: &AgentSpec,
    config: &StartConfig,
    ports: &[PortMapping],
    state: AgentState,
) -> Result<(AgentState, DockerAgentGuard)> {
    let egress = egress(
        cfg!(target_os = "linux"),
        config.broker.is_some(),
        std::env::var(ALLOW_DOCKER_EGRESS_ENV).is_ok_and(|v| v == "1"),
    )?;
    if egress == Egress::Open {
        eprintln!(
            "warning: docker agent {} can reach the internet without going through the \
             egress broker ({ALLOW_DOCKER_EGRESS_ENV}=1)",
            config.name
        );
    }
    let mut guard = DockerAgentGuard::new(Arc::new(docker.clone()));
    match start_guarded(docker, spec, config, ports, state, egress, &mut guard).await {
        Ok(state) => Ok((state, guard)),
        Err(e) => {
            guard.teardown().await;
            Err(e)
        }
    }
}

async fn start_guarded(
    docker: &qontain_docker::DockerBackend,
    spec: &AgentSpec,
    config: &StartConfig,
    ports: &[PortMapping],
    mut state: AgentState,
    egress: Egress,
    guard: &mut DockerAgentGuard,
) -> Result<AgentState> {
    // A reference without a tag gets :latest; "python:3.12-slim" passes.
    let image = if spec.runtime.base.contains(':') {
        spec.runtime.base.clone()
    } else {
        format!("{}:latest", spec.runtime.base)
    };
    let volumes = spec
        .volumes
        .iter()
        .map(|v| {
            let mount = crate::spec::agent::VolumeMount::parse(v)?;
            Ok(qontain_docker::VolumeMount {
                host_path: mount.host,
                container_path: mount.container,
                read_only: mount.read_only,
            })
        })
        .collect::<Result<_>>()?;

    let network_mode = match egress {
        Egress::Unbrokered => config.network.clone(),
        Egress::Lockdown | Egress::Open => {
            let network = docker
                .create_agent_network(&config.name, egress == Egress::Lockdown)
                .await?;
            guard.parts.network = Some(network.clone());
            Some(network)
        }
    };
    #[cfg(target_os = "linux")]
    let mut watch = None;
    let mut broker_host = "host.docker.internal".to_string();
    if egress == Egress::Lockdown
        && let (Some(network), Some(broker)) = (&network_mode, &config.broker)
    {
        let gateway = docker
            .network_gateway(network)
            .await?
            .ok_or_else(|| anyhow::anyhow!("network {network} has no gateway"))?;
        let ip: std::net::IpAddr = gateway.parse()?;
        let (_, listener) = broker
            .broker
            .bind(std::net::SocketAddr::new(ip, broker.port))
            .await?;
        guard.parts.listener = Some(Box::new(AbortOnDrop(tokio::spawn(async move {
            if let Err(e) = listener.serve().await {
                tracing::error!(error = %e, "Egress broker listener exited");
            }
        }))));
        #[cfg(target_os = "linux")]
        if nix::unistd::geteuid().is_root() {
            let bridge = docker.network_bridge(network).await?;
            let (gateway, port) = (gateway.clone(), broker.port);
            let tag = state.instance_id.clone().unwrap_or_default();
            let firewall = tokio::task::spawn_blocking(move || {
                host_firewall::HostFirewall::lock(&bridge, &gateway, port, &tag)
            })
            .await??;
            watch = Some(firewall.watch());
            guard.parts.firewall = Some(Box::new(firewall));
        } else {
            eprintln!(
                "warning: not running as root, so docker agent {} can reach services \
                 listening on this host; run qontain with sudo to block them",
                config.name
            );
        }
        broker_host = gateway;
    }

    let broker_url = config
        .broker
        .as_ref()
        .map(|b| format!("http://{broker_host}:{}", b.port));
    let env = agent_env::agent_env_for(
        &config.env,
        spec,
        broker_url.as_deref().map(|url| agent_env::BrokerEnv {
            url,
            token: config.broker.as_ref().and_then(|b| b.token.as_deref()),
        }),
    );
    let extra_hosts = if egress == Egress::Open {
        vec!["host.docker.internal:host-gateway".to_string()]
    } else {
        Vec::new()
    };
    let (memory_bytes, cpu_quota) =
        match crate::runtime::isolation::IsolationBackend::from_spec(spec)? {
            crate::runtime::isolation::IsolationBackend::Container(backend) => (
                Some(i64::from(backend.memory_mb) * 1024 * 1024),
                Some((backend.cpus * 100_000.0) as i64),
            ),
            _ => (None, None),
        };
    let docker_ports = if egress == Egress::Lockdown {
        Vec::new()
    } else {
        ports
            .iter()
            .map(|p| qontain_docker::PortMapping {
                host_port: p.host,
                container_port: p.container,
                protocol: "tcp".to_string(),
            })
            .collect()
    };
    let docker_config = qontain_docker::DockerContainerConfig {
        name: config.name.clone(),
        image: image.clone(),
        // Empty entrypoint: no override, the image's CMD runs.
        command: if spec.entrypoint.is_empty() {
            vec![]
        } else {
            vec![spec.entrypoint.clone()]
        },
        env,
        ports: docker_ports,
        volumes,
        memory_bytes,
        cpu_quota,
        network_mode,
        extra_hosts,
    };

    // By name until the id is known, so a container created by a start that
    // then fails is still removed.
    guard.parts.container = Some(config.name.clone());
    let container = docker.create_and_start(&docker_config).await?;
    guard.parts.container = Some(container.id.clone());
    #[cfg(target_os = "linux")]
    if let Some(watch) = watch {
        let fail_closed = stop_on_firewall_loss(docker, &container.id, &config.name);
        guard.parts.firewall_guard = Some(Box::new(watch.start(fail_closed)?));
    }
    let info = docker.inspect_container(&container.id).await?;
    if egress == Egress::Lockdown && !ports.is_empty() {
        let forwarder = PortForwarder::start(
            info.ip_address.parse()?,
            &ports.iter().map(PortMapping::pair).collect::<Vec<_>>(),
        )
        .await?;
        guard.parts.ports = Some(Box::new(forwarder));
    }

    state.id = container.id.clone();
    state.image = image;
    // Docker manages the process: there is no host pid to signal.
    state.pid = 0;
    state.isolation = "docker".to_string();
    state.container_ip = Some(info.ip_address).filter(|ip| !ip.is_empty());
    tracing::info!(agent = %config.name, id = %container.id, "Agent started in Docker");
    Ok(state)
}

/// Kills the agent's container, for a host firewall that cannot be put
/// back: an agent whose isolation cannot be kept is stopped, not left open.
#[cfg(target_os = "linux")]
fn stop_on_firewall_loss(
    docker: &qontain_docker::DockerBackend,
    container: &str,
    name: &str,
) -> impl FnOnce() + Send + 'static {
    let runtime = tokio::runtime::Handle::current();
    let (docker, container, name) = (docker.clone(), container.to_string(), name.to_string());
    move || {
        tracing::error!(name = %name, "Stopping the docker agent: its host firewall is gone");
        if let Err(e) = runtime.block_on(docker.kill(&container)) {
            tracing::error!(name = %name, error = %e, "Failed to stop the docker agent");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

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

    fn armed_guard(log: &Arc<Log>) -> DockerAgentGuard {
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
    async fn teardown_removes_the_container_before_the_firewall() {
        let log = Arc::new(Log::default());
        armed_guard(&log).teardown().await;
        assert_eq!(
            log.events(),
            [
                "container c1",
                "ports",
                "listener",
                "firewall guard",
                "firewall",
                "network qontain-w"
            ]
        );
    }

    #[tokio::test]
    async fn a_defused_guard_leaves_the_agent_running() {
        let log = Arc::new(Log::default());
        let parts = armed_guard(&log).defuse();
        tokio::task::yield_now().await;
        assert!(log.events().is_empty(), "{:?}", log.events());
        parts.teardown(&FakeDocker(log.clone())).await;
        assert_eq!(log.events()[0], "container c1");
        assert_eq!(log.events().last().unwrap(), "network qontain-w");
    }

    #[tokio::test]
    async fn an_abandoned_start_is_still_torn_down_in_order() {
        let log = Arc::new(Log::default());
        drop(armed_guard(&log));
        for _ in 0..100 {
            if log.events().len() == 6 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(
            log.events(),
            [
                "container c1",
                "ports",
                "listener",
                "firewall guard",
                "firewall",
                "network qontain-w"
            ]
        );
    }

    #[test]
    fn brokered_docker_agents_need_closed_egress_or_an_explicit_opt_in() {
        assert_eq!(egress(true, true, false).unwrap(), Egress::Lockdown);
        assert_eq!(egress(false, false, false).unwrap(), Egress::Unbrokered);
        let err = egress(false, true, false).unwrap_err().to_string();
        assert!(err.contains(ALLOW_DOCKER_EGRESS_ENV), "{err}");
        assert_eq!(egress(false, true, true).unwrap(), Egress::Open);
    }
}
