use anyhow::Result;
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

#[derive(Debug, Clone)]
pub struct PortMapping {
    pub host_port: u16,
    pub container_port: u16,
    pub protocol: String,
}

#[derive(Debug, Clone)]
pub struct VolumeMount {
    pub host_path: String,
    pub container_path: String,
    pub read_only: bool,
}

#[derive(Debug)]
pub struct RunningContainer {
    pub id: String,
    pub name: String,
}

#[derive(Clone)]
pub struct DockerBackend {
    client: Docker,
}

impl DockerBackend {
    pub async fn connect() -> Result<Self> {
        let client = Docker::connect_with_local_defaults()
            .map_err(|e| anyhow::anyhow!("Failed to connect to Docker: {}", e))?;

        client
            .ping()
            .await
            .map_err(|e| anyhow::anyhow!("Docker daemon not reachable: {}", e))?;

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
            step.map_err(|e| anyhow::anyhow!("Failed to pull {}: {}", image, e))?;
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
                anyhow::bail!(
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
            .map_err(|e| anyhow::anyhow!("Failed to create container '{}': {}", config.name, e))?;

        self.client
            .start_container(&response.id, None::<StartContainerOptions>)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to start container '{}': {}", config.name, e))?;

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

    pub async fn stop(&self, container_id: &str, timeout_secs: i64) -> Result<()> {
        let t = timeout_secs.clamp(i32::MIN.into(), i32::MAX.into()) as i32;
        let options = StopContainerOptionsBuilder::new().t(t).build();

        self.client
            .stop_container(container_id, Some(options))
            .await
            .map_err(|e| anyhow::anyhow!("Failed to stop container: {}", e))?;

        tracing::info!(id = %container_id, "Container stopped");
        Ok(())
    }

    pub async fn remove(&self, container_id: &str, force: bool) -> Result<()> {
        let options = RemoveContainerOptionsBuilder::new().force(force).build();

        self.client
            .remove_container(container_id, Some(options))
            .await
            .map_err(|e| anyhow::anyhow!("Failed to remove container: {}", e))?;

        Ok(())
    }

    /// Create an isolated bridge network for a single agent, so agents
    /// cannot reach each other by container IP. `internal: true` also cuts
    /// off direct outbound — all egress must go through the broker via the
    /// host gateway. Idempotent: an existing network of the same name is
    /// reused. Returns the network name.
    pub async fn create_agent_network(&self, agent_name: &str, internal: bool) -> Result<String> {
        let name = format!("qontain-{}", agent_name);

        // Reuse if it already exists with the same isolation (idempotent
        // across restarts); replace a leftover with different isolation.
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
            driver: Some("bridge".to_string()),
            internal: Some(internal),
            attachable: Some(false),
            ingress: Some(false),
            enable_ipv6: Some(false),
            ..Default::default()
        };
        self.client
            .create_network(options)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to create network '{}': {}", name, e))?;

        tracing::info!(network = %name, internal, "Created isolated agent network");
        Ok(name)
    }

    /// The host-side address of a bridge network: its gateway.
    pub async fn network_gateway(&self, name: &str) -> Result<Option<String>> {
        let network = self
            .client
            .inspect_network(name, None::<InspectNetworkOptions>)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to inspect network '{}': {}", name, e))?;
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
            .map_err(|e| anyhow::anyhow!("Failed to inspect network '{}': {}", name, e))?;
        if let Some(bridge) = network
            .options
            .as_ref()
            .and_then(|o| o.get("com.docker.network.bridge.name"))
        {
            return Ok(bridge.clone());
        }
        let id = network
            .id
            .ok_or_else(|| anyhow::anyhow!("network '{}' has no id", name))?;
        Ok(format!("br-{}", &id[..id.len().min(12)]))
    }

    pub async fn remove_network(&self, name: &str) -> Result<()> {
        self.client
            .remove_network(name)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to remove network '{}': {}", name, e))?;
        Ok(())
    }

    pub async fn kill(&self, container_id: &str) -> Result<()> {
        self.client
            .kill_container(container_id, None::<KillContainerOptions>)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to kill container: {}", e))?;

        Ok(())
    }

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
            .map_err(|e| anyhow::anyhow!("Failed to list containers: {}", e))?;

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

    pub async fn inspect_container(&self, container_id: &str) -> Result<ContainerInspect> {
        let info = self
            .client
            .inspect_container(container_id, None)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to inspect container: {}", e))?;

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

    pub async fn is_available() -> bool {
        match Docker::connect_with_local_defaults() {
            Ok(client) => client.ping().await.is_ok(),
            Err(_) => false,
        }
    }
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
        cap_drop: Some(vec!["ALL".to_string()]),
        cap_add: non_empty(&hardening.cap_add),
        security_opt: Some(vec!["no-new-privileges:true".to_string()]),
        // A real init reaps orphans and forwards signals to the agent.
        init: Some(true),
        readonly_rootfs: Some(hardening.readonly_rootfs),
        tmpfs: hardening
            .readonly_rootfs
            .then(|| HashMap::from([("/tmp".to_string(), READONLY_TMPFS_OPTIONS.to_string())])),
        ..Default::default()
    }
}

fn exposed_ports(config: &DockerContainerConfig) -> Vec<String> {
    config
        .ports
        .iter()
        .map(|port| format!("{}/{}", port.container_port, port.protocol))
        .collect()
}

fn port_bindings(config: &DockerContainerConfig) -> PortMap {
    config
        .ports
        .iter()
        .map(|port| {
            (
                format!("{}/{}", port.container_port, port.protocol),
                Some(vec![PortBinding {
                    host_ip: Some("127.0.0.1".to_string()),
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

#[derive(Debug, Clone)]
pub struct ContainerInfo {
    pub id: String,
    pub name: String,
    pub image: String,
    pub status: String,
    pub state: String,
}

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
mod tests {
    use super::*;

    fn config() -> DockerContainerConfig {
        DockerContainerConfig {
            name: "agent".into(),
            image: "busybox:latest".into(),
            command: vec!["sleep".into(), "1".into()],
            env: vec![],
            ports: vec![PortMapping {
                host_port: 8080,
                container_port: 80,
                protocol: "tcp".into(),
            }],
            volumes: vec![
                VolumeMount {
                    host_path: "/srv/data:weird".into(),
                    container_path: "/data".into(),
                    read_only: true,
                },
                VolumeMount {
                    host_path: "/srv/out".into(),
                    container_path: "/out".into(),
                    read_only: false,
                },
            ],
            memory_bytes: Some(256 << 20),
            cpu_quota: Some(50_000),
            network_mode: None,
            extra_hosts: vec![],
        }
    }

    #[test]
    fn every_container_is_hardened_by_default() {
        let created = container_config(&config(), &DockerHardening::default());
        let host = created.host_config.unwrap();
        assert_eq!(host.cap_drop, Some(vec!["ALL".to_string()]));
        assert_eq!(host.cap_add, None);
        assert_eq!(host.privileged, Some(false));
        assert_eq!(
            host.security_opt,
            Some(vec!["no-new-privileges:true".to_string()])
        );
        assert_eq!(host.pids_limit, Some(DEFAULT_PIDS_LIMIT));
        assert_eq!(
            host.memory_swap, host.memory,
            "swap must not extend the memory limit"
        );
        assert_eq!(host.init, Some(true));
        assert_eq!(host.readonly_rootfs, Some(false));
        assert_eq!(host.tmpfs, None);
        assert_eq!(host.binds, None, "volumes must not go through bind strings");
        assert_eq!(
            created.user, None,
            "the image's user applies unless configured"
        );
        assert!(is_managed(created.labels.as_ref()));
    }

    #[test]
    fn hardening_options_reach_the_request() {
        let hardening = DockerHardening {
            user: Some("1000:1000".into()),
            pids_limit: 32,
            readonly_rootfs: true,
            cap_add: vec!["NET_BIND_SERVICE".into()],
        };
        let created = container_config(&config(), &hardening);
        assert_eq!(created.user.as_deref(), Some("1000:1000"));
        let host = created.host_config.unwrap();
        assert_eq!(host.pids_limit, Some(32));
        assert_eq!(host.readonly_rootfs, Some(true));
        assert_eq!(host.tmpfs.unwrap()["/tmp"], READONLY_TMPFS_OPTIONS);
        assert_eq!(host.cap_add, Some(vec!["NET_BIND_SERVICE".to_string()]));
        assert_eq!(host.cap_drop, Some(vec!["ALL".to_string()]));
    }

    #[test]
    fn volumes_become_structured_bind_mounts() {
        let mounts = mounts(&config());
        assert_eq!(mounts.len(), 2);
        // A ':' in the path stays part of the path.
        assert_eq!(mounts[0].source.as_deref(), Some("/srv/data:weird"));
        assert_eq!(mounts[0].target.as_deref(), Some("/data"));
        assert_eq!(mounts[0].read_only, Some(true));
        assert_eq!(mounts[1].read_only, Some(false));
        for mount in &mounts {
            assert_eq!(mount.typ, Some(MountType::BIND));
            let options = mount.bind_options.as_ref().unwrap();
            assert_eq!(
                options.propagation,
                Some(MountBindOptionsPropagationEnum::RPRIVATE)
            );
        }
    }

    #[test]
    fn ports_publish_on_loopback_only() {
        let bindings = port_bindings(&config());
        let binding = &bindings["80/tcp"].as_ref().unwrap()[0];
        assert_eq!(binding.host_ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(binding.host_port.as_deref(), Some("8080"));
        assert!(exposed_ports(&config()).contains(&"80/tcp".to_string()));
    }

    #[test]
    fn only_labelled_containers_count_as_ours() {
        assert!(!is_managed(None));
        assert!(!is_managed(Some(&HashMap::new())));
        let other = HashMap::from([("com.example".to_string(), "x".to_string())]);
        assert!(!is_managed(Some(&other)));
        let ours = HashMap::from([(MANAGED_LABEL.to_string(), "true".to_string())]);
        assert!(is_managed(Some(&ours)));
    }
}
