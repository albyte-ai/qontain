//! Running agents as hardened Docker containers, and the per-agent networks
//! that keep them apart.

use anyhow::{Result, anyhow, bail};
use bollard::Docker;
use bollard::container::LogOutput;
use bollard::models::{
    ContainerCreateBody, HostConfig, Mount, MountBindOptions, MountBindOptionsPropagationEnum,
    MountType, NetworkCreateRequest, PortBinding, PortMap,
};
use bollard::query_parameters::{
    CreateContainerOptionsBuilder, CreateImageOptionsBuilder, InspectNetworkOptions,
    KillContainerOptions, ListContainersOptionsBuilder, LogsOptionsBuilder,
    RemoveContainerOptionsBuilder, StartContainerOptions, StopContainerOptionsBuilder,
};
use std::collections::HashMap;
use tokio_stream::StreamExt;

/// Label on every container qontain creates. A container of the same name
/// without it is someone else's, and is never removed.
pub const MANAGED_LABEL: &str = "io.qontain.managed";
/// Processes a container may run unless configured otherwise.
pub const DEFAULT_PIDS_LIMIT: i64 = 256;
/// The writable /tmp of a read-only container.
const READONLY_TMPFS_OPTIONS: &str = "rw,nosuid,nodev,noexec,size=64m";
const READONLY_TMPFS_PATH: &str = "/tmp";
/// Published ports listen on the host's loopback only.
const PUBLISH_HOST_IP: &str = "127.0.0.1";
const DROP_ALL_CAPABILITIES: &str = "ALL";
const NO_NEW_PRIVILEGES: &str = "no-new-privileges:true";
const NETWORK_PREFIX: &str = "qontain-";
const BRIDGE_DRIVER: &str = "bridge";
/// The network option naming a bridge network's host interface.
const BRIDGE_NAME_OPTION: &str = "com.docker.network.bridge.name";
/// Docker names a bridge without that option `br-` and the network id's
/// first 12 characters.
const BRIDGE_PREFIX: &str = "br-";
const BRIDGE_ID_LEN: usize = 12;

/// Hardening beyond [`DockerContainerConfig`]; the defaults apply to every
/// container qontain creates.
#[derive(Debug, Clone)]
pub struct DockerHardening {
    /// `user[:group]` to run as. None keeps the image's USER (the image
    /// decides whether it runs as root); the container is never privileged
    /// and holds no capabilities either way.
    pub user: Option<String>,
    pub pids_limit: i64,
    /// Read-only root filesystem, with a tmpfs /tmp.
    pub readonly_rootfs: bool,
    /// Capabilities added back after dropping all of them; none by default.
    pub cap_add: Vec<String>,
}

impl Default for DockerHardening {
    fn default() -> Self {
        Self {
            user: None,
            pids_limit: DEFAULT_PIDS_LIMIT,
            readonly_rootfs: false,
            cap_add: Vec::new(),
        }
    }
}

/// What to run: image, command, resources, ports, volumes and network.
#[derive(Debug, Clone)]
pub struct DockerContainerConfig {
    pub name: String,
    pub image: String,
    pub command: Vec<String>,
    pub env: Vec<String>,
    pub ports: Vec<PortMapping>,
    pub volumes: Vec<VolumeMount>,
    pub memory_bytes: Option<i64>,
    pub cpu_quota: Option<i64>,
    pub network_mode: Option<String>,
    /// Extra /etc/hosts entries, e.g. "host.docker.internal:host-gateway"
    /// so containers can reach host-side services like the egress broker.
    pub extra_hosts: Vec<String>,
}

/// A container port published on the host's loopback.
#[derive(Debug, Clone)]
pub struct PortMapping {
    pub host_port: u16,
    pub container_port: u16,
    pub protocol: String,
}

/// A host directory bind-mounted into the container.
#[derive(Debug, Clone)]
pub struct VolumeMount {
    pub host_path: String,
    pub container_path: String,
    pub read_only: bool,
}

/// A container qontain started.
#[derive(Debug)]
pub struct RunningContainer {
    pub id: String,
    pub name: String,
}

/// A connection to the local Docker daemon.
#[derive(Clone)]
pub struct DockerBackend {
    client: Docker,
}

impl DockerBackend {
    /// Connect to the daemon at the usual local socket, checking it answers.
    pub async fn connect() -> Result<Self> {
        let client = Docker::connect_with_local_defaults()
            .map_err(|e| anyhow!("Failed to connect to Docker: {e}"))?;

        client
            .ping()
            .await
            .map_err(|e| anyhow!("Docker daemon not reachable: {e}"))?;

        tracing::info!("Connected to Docker daemon");
        Ok(Self { client })
    }

    /// Pull `image` unless the daemon already has it.
    pub async fn ensure_image(&self, image: &str) -> Result<()> {
        if self.client.inspect_image(image).await.is_ok() {
            return Ok(());
        }
        tracing::info!(image, "Pulling image");
        let options = CreateImageOptionsBuilder::new().from_image(image).build();
        let mut progress = self.client.create_image(Some(options), None, None);
        while let Some(step) = progress.next().await {
            step.map_err(|e| anyhow!("Failed to pull {image}: {e}"))?;
        }
        Ok(())
    }

    /// Create and start with the default [`DockerHardening`].
    pub async fn create_and_start(
        &self,
        config: &DockerContainerConfig,
    ) -> Result<RunningContainer> {
        self.create_and_start_with(config, &DockerHardening::default())
            .await
    }

    /// Create and start `config` with `hardening`, first removing a stale
    /// container of ours with the same name; one that is not ours is an
    /// error and is left alone.
    pub async fn create_and_start_with(
        &self,
        config: &DockerContainerConfig,
        hardening: &DockerHardening,
    ) -> Result<RunningContainer> {
        self.ensure_image(&config.image).await?;
        let container_config = container_config(config, hardening);
        let options = CreateContainerOptionsBuilder::new()
            .name(&config.name)
            .build();

        // Reap a stale container of ours with this name first: crashed or
        // SIGKILL'd runs skip teardown, and every restart would then fail
        // with 409 Conflict. Anything else of that name is left alone.
        if let Ok(existing) = self.client.inspect_container(&config.name, None).await {
            let labels = existing.config.and_then(|c| c.labels);
            if !is_managed(labels.as_ref()) {
                bail!(
                    "a container named '{}' already exists and was not created by qontain; \
                     remove or rename it (docker rm {}) and retry",
                    config.name,
                    config.name
                );
            }
            tracing::info!(name = %config.name, "Removing stale qontain container with same name");
            self.remove(&config.name, true).await?;
        }

        let response = self
            .client
            .create_container(Some(options), container_config)
            .await
            .map_err(|e| anyhow!("Failed to create container '{}': {e}", config.name))?;

        self.client
            .start_container(&response.id, None::<StartContainerOptions>)
            .await
            .map_err(|e| anyhow!("Failed to start container '{}': {e}", config.name))?;

        tracing::info!(
            name = %config.name,
            id = %response.id,
            image = %config.image,
            "Container started"
        );

        Ok(RunningContainer {
            id: response.id,
            name: config.name.clone(),
        })
    }

    /// Stop the container, killing it after `timeout_secs`.
    pub async fn stop(&self, container_id: &str, timeout_secs: i64) -> Result<()> {
        let t = timeout_secs.clamp(i32::MIN.into(), i32::MAX.into()) as i32;
        let options = StopContainerOptionsBuilder::new().t(t).build();

        self.client
            .stop_container(container_id, Some(options))
            .await
            .map_err(|e| anyhow!("Failed to stop container {container_id}: {e}"))?;

        tracing::info!(id = %container_id, "Container stopped");
        Ok(())
    }

    /// Remove the container; `force` kills it first if it runs.
    pub async fn remove(&self, container_id: &str, force: bool) -> Result<()> {
        let options = RemoveContainerOptionsBuilder::new().force(force).build();

        self.client
            .remove_container(container_id, Some(options))
            .await
            .map_err(|e| anyhow!("Failed to remove container {container_id}: {e}"))?;

        Ok(())
    }

    /// Create an isolated bridge network for a single agent, so agents
    /// cannot reach each other by container IP. `internal: true` also cuts
    /// off direct outbound, so all egress goes through the broker via the
    /// host gateway. An existing network of the same name and isolation is
    /// reused. Returns the network name.
    pub async fn create_agent_network(&self, agent_name: &str, internal: bool) -> Result<String> {
        let name = network_name(agent_name);
        if let Ok(existing) = self
            .client
            .inspect_network(&name, None::<InspectNetworkOptions>)
            .await
        {
            if existing.internal.unwrap_or(false) == internal {
                return Ok(name);
            }
            let _ = self.client.remove_network(&name).await;
        }

        let options = NetworkCreateRequest {
            name: name.clone(),
            driver: Some(BRIDGE_DRIVER.to_string()),
            internal: Some(internal),
            attachable: Some(false),
            ingress: Some(false),
            enable_ipv6: Some(false),
            ..Default::default()
        };
        self.client
            .create_network(options)
            .await
            .map_err(|e| anyhow!("Failed to create network '{name}': {e}"))?;

        tracing::info!(network = %name, internal, "Created isolated agent network");
        Ok(name)
    }

    /// The host-side address of a bridge network: its gateway.
    pub async fn network_gateway(&self, name: &str) -> Result<Option<String>> {
        let network = self
            .client
            .inspect_network(name, None::<InspectNetworkOptions>)
            .await
            .map_err(|e| anyhow!("Failed to inspect network '{name}': {e}"))?;
        Ok(network
            .ipam
            .and_then(|ipam| ipam.config)
            .into_iter()
            .flatten()
            .find_map(|c| c.gateway))
    }

    /// The host interface of a bridge network.
    pub async fn network_bridge(&self, name: &str) -> Result<String> {
        let network = self
            .client
            .inspect_network(name, None::<InspectNetworkOptions>)
            .await
            .map_err(|e| anyhow!("Failed to inspect network '{name}': {e}"))?;
        bridge_name(network.options.as_ref(), network.id.as_deref())
            .ok_or_else(|| anyhow!("network '{name}' has no id"))
    }

    pub async fn remove_network(&self, name: &str) -> Result<()> {
        self.client
            .remove_network(name)
            .await
            .map_err(|e| anyhow!("Failed to remove network '{name}': {e}"))?;
        Ok(())
    }

    /// Send the container SIGKILL.
    pub async fn kill(&self, container_id: &str) -> Result<()> {
        self.client
            .kill_container(container_id, None::<KillContainerOptions>)
            .await
            .map_err(|e| anyhow!("Failed to kill container {container_id}: {e}"))?;

        Ok(())
    }

    /// The container's last `tail` lines of output, as far as they could
    /// be read.
    pub async fn logs(&self, container_id: &str, tail: u64) -> Result<Vec<String>> {
        let options = LogsOptionsBuilder::new()
            .stdout(true)
            .stderr(true)
            .tail(&tail.to_string())
            .build();

        let mut stream = self.client.logs(container_id, Some(options));
        let mut lines = Vec::new();

        while let Some(Ok(output)) = stream.next().await {
            lines.push(output.to_string());
        }

        Ok(lines)
    }

    /// Copy a container's output to this process's stdout and stderr until
    /// the container exits.
    pub async fn stream_logs(&self, container_id: &str) -> Result<()> {
        use std::io::Write;
        let options = LogsOptionsBuilder::new()
            .follow(true)
            .stdout(true)
            .stderr(true)
            .build();
        let mut stream = self.client.logs(container_id, Some(options));
        while let Some(Ok(output)) = stream.next().await {
            match output {
                LogOutput::StdErr { message } => {
                    let _ = std::io::stderr().write_all(&message);
                }
                other => {
                    let mut out = std::io::stdout();
                    let _ = out.write_all(&other.into_bytes());
                    let _ = out.flush();
                }
            }
        }
        Ok(())
    }

    /// Running containers, only those with `label_filter` unless it is
    /// empty.
    pub async fn list_running(&self, label_filter: &str) -> Result<Vec<ContainerInfo>> {
        let mut filters = HashMap::new();
        filters.insert("status", vec!["running"]);
        if !label_filter.is_empty() {
            filters.insert("label", vec![label_filter]);
        }

        let options = ListContainersOptionsBuilder::new()
            .filters(&filters)
            .build();

        let containers = self
            .client
            .list_containers(Some(options))
            .await
            .map_err(|e| anyhow!("Failed to list containers: {e}"))?;

        let mut result = Vec::new();
        for c in containers {
            result.push(ContainerInfo {
                id: c.id.unwrap_or_default(),
                name: c
                    .names
                    .and_then(|n| n.into_iter().next())
                    .unwrap_or_default()
                    .trim_start_matches('/')
                    .to_string(),
                image: c.image.unwrap_or_default(),
                status: c.status.unwrap_or_default(),
                state: c.state.map(|s| s.to_string()).unwrap_or_default(),
            });
        }

        Ok(result)
    }

    /// The container's state, image and address.
    pub async fn inspect_container(&self, container_id: &str) -> Result<ContainerInspect> {
        let info = self
            .client
            .inspect_container(container_id, None)
            .await
            .map_err(|e| anyhow!("Failed to inspect container {container_id}: {e}"))?;

        let state = info.state.unwrap_or_default();
        let config = info.config.unwrap_or_default();
        let network = info.network_settings.unwrap_or_default();

        Ok(ContainerInspect {
            id: info.id.unwrap_or_default(),
            name: info
                .name
                .unwrap_or_default()
                .trim_start_matches('/')
                .to_string(),
            image: config.image.unwrap_or_default(),
            status: state.status.map(|s| format!("{:?}", s)).unwrap_or_default(),
            started_at: state.started_at.unwrap_or_default(),
            ip_address: network
                .networks
                .and_then(|n| n.values().next().and_then(|v| v.ip_address.clone()))
                .unwrap_or_default(),
        })
    }

    /// Whether a Docker daemon answers at the usual local socket.
    pub async fn is_available() -> bool {
        match Docker::connect_with_local_defaults() {
            Ok(client) => client.ping().await.is_ok(),
            Err(_) => false,
        }
    }
}

/// The network an agent's container joins.
fn network_name(agent_name: &str) -> String {
    format!("{NETWORK_PREFIX}{agent_name}")
}

/// A bridge network's host interface: the name it was given, else the one
/// Docker derives from its id.
fn bridge_name(options: Option<&HashMap<String, String>>, id: Option<&str>) -> Option<String> {
    if let Some(bridge) = options.and_then(|o| o.get(BRIDGE_NAME_OPTION)) {
        return Some(bridge.clone());
    }
    let id = id?;
    let short = id
        .char_indices()
        .nth(BRIDGE_ID_LEN)
        .map_or(id, |(end, _)| &id[..end]);
    Some(format!("{BRIDGE_PREFIX}{short}"))
}

/// Whether a container's labels mark it as created by qontain.
fn is_managed(labels: Option<&HashMap<String, String>>) -> bool {
    labels.is_some_and(|l| l.contains_key(MANAGED_LABEL))
}

fn non_empty(items: &[String]) -> Option<Vec<String>> {
    (!items.is_empty()).then(|| items.to_vec())
}

/// The create request for `config`, hardened.
fn container_config(
    config: &DockerContainerConfig,
    hardening: &DockerHardening,
) -> ContainerCreateBody {
    ContainerCreateBody {
        image: Some(config.image.clone()),
        cmd: non_empty(&config.command),
        env: non_empty(&config.env),
        user: hardening.user.clone(),
        labels: Some(HashMap::from([(
            MANAGED_LABEL.to_string(),
            "true".to_string(),
        )])),
        exposed_ports: Some(exposed_ports(config)),
        host_config: Some(host_config(config, hardening)),
        ..Default::default()
    }
}

fn host_config(config: &DockerContainerConfig, hardening: &DockerHardening) -> HostConfig {
    HostConfig {
        port_bindings: Some(port_bindings(config)),
        mounts: Some(mounts(config)),
        memory: config.memory_bytes,
        // Equal to memory: no swap on top of the memory limit.
        memory_swap: config.memory_bytes,
        cpu_quota: config.cpu_quota,
        pids_limit: Some(hardening.pids_limit),
        network_mode: config.network_mode.clone(),
        extra_hosts: non_empty(&config.extra_hosts),
        privileged: Some(false),
        cap_drop: Some(vec![DROP_ALL_CAPABILITIES.to_string()]),
        cap_add: non_empty(&hardening.cap_add),
        security_opt: Some(vec![NO_NEW_PRIVILEGES.to_string()]),
        // A real init reaps orphans and forwards signals to the agent.
        init: Some(true),
        readonly_rootfs: Some(hardening.readonly_rootfs),
        tmpfs: hardening.readonly_rootfs.then(|| {
            HashMap::from([(
                READONLY_TMPFS_PATH.to_string(),
                READONLY_TMPFS_OPTIONS.to_string(),
            )])
        }),
        ..Default::default()
    }
}

/// `port/protocol`, as Docker names a container port.
fn port_key(port: &PortMapping) -> String {
    format!("{}/{}", port.container_port, port.protocol)
}

fn exposed_ports(config: &DockerContainerConfig) -> Vec<String> {
    config.ports.iter().map(port_key).collect()
}

fn port_bindings(config: &DockerContainerConfig) -> PortMap {
    config
        .ports
        .iter()
        .map(|port| {
            (
                port_key(port),
                Some(vec![PortBinding {
                    host_ip: Some(PUBLISH_HOST_IP.to_string()),
                    host_port: Some(port.host_port.to_string()),
                }]),
            )
        })
        .collect()
}

/// Volumes as structured bind mounts: unlike "src:dst:ro" strings, a path
/// containing ':' cannot be misparsed into different options.
fn mounts(config: &DockerContainerConfig) -> Vec<Mount> {
    config
        .volumes
        .iter()
        .map(|v| Mount {
            typ: Some(MountType::BIND),
            source: Some(v.host_path.clone()),
            target: Some(v.container_path.clone()),
            read_only: Some(v.read_only),
            bind_options: Some(MountBindOptions {
                propagation: Some(MountBindOptionsPropagationEnum::RPRIVATE),
                // As `-v` did: create a missing host directory.
                create_mountpoint: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        })
        .collect()
}

/// A running container, as listed.
#[derive(Debug, Clone)]
pub struct ContainerInfo {
    pub id: String,
    pub name: String,
    pub image: String,
    pub status: String,
    pub state: String,
}

/// A container's details, as inspected.
#[derive(Debug, Clone)]
pub struct ContainerInspect {
    pub id: String,
    pub name: String,
    pub image: String,
    pub status: String,
    pub started_at: String,
    pub ip_address: String,
}

#[cfg(test)]
mod tests;
