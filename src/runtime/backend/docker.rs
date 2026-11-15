//! Docker agents. On Linux a brokered agent gets an internal network (no
//! route out), the broker listens on that network's gateway, the one host
//! address the agent can reach, and host firewall rules keep it off every
//! other service on that address. Docker does not publish ports on
//! internal networks, so qontain publishes them itself.

#[cfg(target_os = "linux")]
pub(crate) mod host_firewall;

use crate::runtime::port_forward::PortForwarder;
use crate::runtime::{StartConfig, agent_env};
use crate::spec::AgentSpec;
use crate::spec::agent::PortMapping;
use crate::state::AgentState;
use anyhow::{Context, Result};
use async_trait::async_trait;
use std::sync::Arc;

/// Opt-in to brokered docker agents where qontain cannot cut off their
/// direct egress (Docker Desktop on macOS runs containers in a VM).
pub const ALLOW_DOCKER_EGRESS_ENV: &str = "QONTAIN_ALLOW_DOCKER_EGRESS";

/// How a docker agent with open egress reaches the host, and the extra
/// host entry that makes the name resolve on Linux too.
const HOST_GATEWAY_NAME: &str = "host.docker.internal";
const HOST_GATEWAY_ENTRY: &str = "host.docker.internal:host-gateway";

/// `DockerBackend::create_agent_network` names an agent's network this
/// plus the agent's name.
const AGENT_NETWORK_PREFIX: &str = "qontain-";

/// The tag docker pulls for a reference that names none.
const DEFAULT_TAG: &str = "latest";

const BYTES_PER_MIB: i64 = 1024 * 1024;
/// Docker's CFS period, in microseconds: a quota of one period is one CPU.
const CPU_PERIOD_US: f32 = 100_000.0;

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

/// What the daemon says about containers, for telling whether a docker
/// agent runs; a trait so the decision is testable without a daemon.
#[async_trait]
pub(crate) trait ContainerStatus: Send + Sync {
    /// The container's state as docker reports it (`Running`, `Exited`, ...).
    async fn state(&self, container: &str) -> Result<String>;
    /// The ids of the running containers qontain created.
    async fn running_ids(&self) -> Result<Vec<String>>;
}

#[async_trait]
impl ContainerStatus for qontain_docker::DockerBackend {
    async fn state(&self, container: &str) -> Result<String> {
        Ok(self.inspect_container(container).await?.status)
    }

    async fn running_ids(&self) -> Result<Vec<String>> {
        let running = self.list_running(qontain_docker::MANAGED_LABEL).await?;
        Ok(running.into_iter().map(|c| c.id).collect())
    }
}

/// Whether a docker agent's container runs: `Some(true)` or `Some(false)`
/// when the daemon can say, `None` when it cannot. A failed inspect alone
/// does not mean the container is gone: the daemon may be unreachable, and
/// taking a live agent for exited would drop its record and remove its
/// host firewall rules while it runs.
pub(crate) async fn is_running(docker: &dyn ContainerStatus, container: &str) -> Option<bool> {
    match docker.state(container).await {
        Ok(state) => Some(state.to_lowercase().contains("running")),
        Err(_) => docker
            .running_ids()
            .await
            .ok()
            .map(|running| running.iter().any(|id| id == container)),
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
    /// What a docker start creates, for an agent another process started:
    /// its container and the network named after it.
    pub(crate) fn created_for(container: &str, agent: &str) -> Self {
        Self {
            container: Some(container.to_string()),
            network: Some(format!("{AGENT_NETWORK_PREFIX}{agent}")),
            ..Default::default()
        }
    }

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

/// `base` with `:latest` added when it names neither a tag nor a digest.
/// Only the last path component can carry a tag: `registry:5000/app` has
/// none, and docker would pull every tag of it.
pub(crate) fn image_reference(base: &str) -> String {
    let last = base.rsplit('/').next().unwrap_or(base);
    if last.contains(':') || base.contains('@') {
        base.to_string()
    } else {
        format!("{base}:{DEFAULT_TAG}")
    }
}

/// The container a docker agent runs as, given its network and
/// environment. Docker publishes no ports on an internal network, so a
/// locked-down agent's are published by qontain instead.
pub(crate) fn container_config(
    spec: &AgentSpec,
    name: &str,
    ports: &[PortMapping],
    egress: Egress,
    network_mode: Option<String>,
    env: Vec<String>,
) -> Result<qontain_docker::DockerContainerConfig> {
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
    let ports = match egress {
        Egress::Lockdown => Vec::new(),
        Egress::Unbrokered | Egress::Open => ports
            .iter()
            .map(|p| qontain_docker::PortMapping {
                host_port: p.host,
                container_port: p.container,
                protocol: "tcp".to_string(),
            })
            .collect(),
    };
    let extra_hosts = match egress {
        Egress::Open => vec![HOST_GATEWAY_ENTRY.to_string()],
        Egress::Unbrokered | Egress::Lockdown => Vec::new(),
    };
    let resources = &spec.runtime.resources;
    Ok(qontain_docker::DockerContainerConfig {
        name: name.to_string(),
        image: image_reference(&spec.runtime.base),
        // Empty entrypoint: no override, the image's CMD runs.
        command: Some(spec.entrypoint.clone())
            .filter(|entrypoint| !entrypoint.is_empty())
            .into_iter()
            .collect(),
        env,
        ports,
        volumes,
        memory_bytes: Some(i64::from(resources.memory_mb()?) * BYTES_PER_MIB),
        cpu_quota: Some((resources.cpus * CPU_PERIOD_US) as i64),
        network_mode,
        extra_hosts,
    })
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

/// The network a docker agent is started on, and how it reaches the broker.
struct AgentNetwork {
    mode: Option<String>,
    broker_url: Option<String>,
    /// The host firewall to guard once the container exists.
    #[cfg(target_os = "linux")]
    firewall: Option<host_firewall::Watch>,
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
    let tag = state.instance_id.clone().unwrap_or_default();
    let network = agent_network(docker, config, egress, &tag, guard).await?;
    let env = agent_env::agent_env_for(
        &config.env,
        spec,
        network
            .broker_url
            .as_deref()
            .map(|url| agent_env::BrokerEnv {
                url,
                token: config.broker.as_ref().and_then(|b| b.token.as_deref()),
            }),
    );
    let docker_config =
        container_config(spec, &config.name, ports, egress, network.mode.clone(), env)?;

    // By name until the id is known, so a container created by a start that
    // then fails is still removed.
    guard.parts.container = Some(config.name.clone());
    let container = docker.create_and_start(&docker_config).await?;
    guard.parts.container = Some(container.id.clone());
    #[cfg(target_os = "linux")]
    if let Some(firewall) = network.firewall {
        let fail_closed = stop_on_firewall_loss(docker, &container.id, &config.name);
        guard.parts.firewall_guard = Some(Box::new(firewall.start(fail_closed)?));
    }
    let info = docker.inspect_container(&container.id).await?;
    if egress == Egress::Lockdown && !ports.is_empty() {
        let address = info
            .ip_address
            .parse()
            .with_context(|| format!("container {} address {:?}", container.id, info.ip_address))?;
        let pairs: Vec<(u16, u16)> = ports.iter().map(PortMapping::pair).collect();
        guard.parts.ports = Some(Box::new(PortForwarder::start(address, &pairs).await?));
    }

    state.id = container.id.clone();
    state.image = docker_config.image;
    // Docker manages the process: there is no host pid to signal.
    state.pid = 0;
    state.isolation = super::RECORDED_DOCKER.to_string();
    state.container_ip = Some(info.ip_address).filter(|ip| !ip.is_empty());
    tracing::info!(agent = %config.name, id = %container.id, "Agent started in Docker");
    Ok(state)
}

/// The requested network for an unbrokered agent; for a brokered one a
/// network of its own, internal and locked down unless egress is open.
async fn agent_network(
    docker: &qontain_docker::DockerBackend,
    config: &StartConfig,
    egress: Egress,
    tag: &str,
    guard: &mut DockerAgentGuard,
) -> Result<AgentNetwork> {
    let Some(broker) = &config.broker else {
        return Ok(AgentNetwork {
            mode: config.network.clone(),
            broker_url: None,
            #[cfg(target_os = "linux")]
            firewall: None,
        });
    };
    let lockdown = egress == Egress::Lockdown;
    let network = docker.create_agent_network(&config.name, lockdown).await?;
    guard.parts.network = Some(network.clone());
    #[cfg(target_os = "linux")]
    let (host, firewall) = if lockdown {
        lock_down(docker, &network, broker, tag, &config.name, guard).await?
    } else {
        (HOST_GATEWAY_NAME.to_string(), None)
    };
    #[cfg(not(target_os = "linux"))]
    let host = {
        let _ = tag;
        HOST_GATEWAY_NAME.to_string()
    };
    Ok(AgentNetwork {
        mode: Some(network),
        broker_url: Some(format!("http://{host}:{}", broker.port)),
        #[cfg(target_os = "linux")]
        firewall,
    })
}

/// Serve the broker on the network's gateway, the one host address the
/// agent can reach, and, as root, firewall every other port on it. Returns
/// the gateway and the firewall to guard.
#[cfg(target_os = "linux")]
async fn lock_down(
    docker: &qontain_docker::DockerBackend,
    network: &str,
    broker: &crate::runtime::BrokerHandle,
    tag: &str,
    name: &str,
    guard: &mut DockerAgentGuard,
) -> Result<(String, Option<host_firewall::Watch>)> {
    let gateway = docker
        .network_gateway(network)
        .await?
        .with_context(|| format!("network {network} has no gateway"))?;
    let ip: std::net::IpAddr = gateway
        .parse()
        .with_context(|| format!("network {network} gateway {gateway:?}"))?;
    let (_, listener) = broker
        .broker
        .bind(std::net::SocketAddr::new(ip, broker.port))
        .await?;
    guard.parts.listener = Some(Box::new(crate::runtime::AbortOnDrop(tokio::spawn(
        async move {
            if let Err(e) = listener.serve().await {
                tracing::error!(error = %e, "Egress broker listener exited");
            }
        },
    ))));
    if !nix::unistd::geteuid().is_root() {
        eprintln!(
            "warning: not running as root, so docker agent {name} can reach services \
             listening on this host; run qontain with sudo to block them"
        );
        return Ok((gateway, None));
    }
    let bridge = docker.network_bridge(network).await?;
    let (rule_gateway, port, tag) = (gateway.clone(), broker.port, tag.to_string());
    let firewall = tokio::task::spawn_blocking(move || {
        host_firewall::HostFirewall::lock(&bridge, &rule_gateway, port, &tag)
    })
    .await??;
    let watch = firewall.watch();
    guard.parts.firewall = Some(Box::new(firewall));
    Ok((gateway, Some(watch)))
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
mod tests;
