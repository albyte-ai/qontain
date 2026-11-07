use anyhow::Result;
use bollard::Docker;
use bollard::container::{
    Config, CreateContainerOptions, ListContainersOptions, LogsOptions, RemoveContainerOptions,
    StartContainerOptions, StopContainerOptions,
};
use bollard::models::{HostConfig, PortBinding, PortMap};
use bollard::network::CreateNetworkOptions;
use std::collections::HashMap;
use tokio_stream::StreamExt;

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
        let options = bollard::image::CreateImageOptions {
            from_image: image,
            ..Default::default()
        };
        let mut progress = self.client.create_image(Some(options), None, None);
        while let Some(step) = progress.next().await {
            step.map_err(|e| anyhow::anyhow!("Failed to pull {}: {}", image, e))?;
        }
        Ok(())
    }

    pub async fn create_and_start(
        &self,
        config: &DockerContainerConfig,
    ) -> Result<RunningContainer> {
        self.ensure_image(&config.image).await?;
        let exposed_ports = self.build_exposed_ports(config);
        let port_bindings = self.build_port_bindings(config);
        let binds = self.build_binds(config);

        let host_config = HostConfig {
            port_bindings: Some(port_bindings),
            binds: Some(binds),
            memory: config.memory_bytes,
            cpu_quota: config.cpu_quota,
            network_mode: config.network_mode.clone(),
            extra_hosts: if config.extra_hosts.is_empty() {
                None
            } else {
                Some(config.extra_hosts.clone())
            },
            ..Default::default()
        };

        let container_config = Config {
            image: Some(config.image.clone()),
            cmd: if config.command.is_empty() {
                None
            } else {
                Some(config.command.clone())
            },
            env: if config.env.is_empty() {
                None
            } else {
                Some(config.env.clone())
            },
            exposed_ports: Some(exposed_ports),
            host_config: Some(host_config),
            ..Default::default()
        };

        let options = CreateContainerOptions {
            name: &config.name,
            platform: None,
        };

        // Reap any stale container with this name first. Crashed or
        // SIGKILL'd prior runs (which skip graceful teardown) leave
        // orphans; without this, every restart fails with a 409 Conflict.
        if self
            .client
            .inspect_container(&config.name, None)
            .await
            .is_ok()
        {
            tracing::info!(name = %config.name, "Removing pre-existing container with same name");
            let _ = self.remove(&config.name, true).await;
        }

        let response = self
            .client
            .create_container(Some(options), container_config)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to create container '{}': {}", config.name, e))?;

        self.client
            .start_container(&response.id, None::<StartContainerOptions<String>>)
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
        let options = StopContainerOptions { t: timeout_secs };

        self.client
            .stop_container(container_id, Some(options))
            .await
            .map_err(|e| anyhow::anyhow!("Failed to stop container: {}", e))?;

        tracing::info!(id = %container_id, "Container stopped");
        Ok(())
    }

    pub async fn remove(&self, container_id: &str, force: bool) -> Result<()> {
        let options = RemoveContainerOptions {
            force,
            ..Default::default()
        };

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
        if let Ok(existing) = self.client.inspect_network::<String>(&name, None).await {
            if existing.internal.unwrap_or(false) == internal {
                return Ok(name);
            }
            let _ = self.client.remove_network(&name).await;
        }

        let options = CreateNetworkOptions {
            name: name.clone(),
            driver: "bridge".to_string(),
            internal,
            check_duplicate: true,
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
            .inspect_network::<String>(name, None)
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
            .inspect_network::<String>(name, None)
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
            .kill_container(
                container_id,
                None::<bollard::container::KillContainerOptions<String>>,
            )
            .await
            .map_err(|e| anyhow::anyhow!("Failed to kill container: {}", e))?;

        Ok(())
    }

    pub async fn logs(&self, container_id: &str, tail: u64) -> Result<Vec<String>> {
        let options = LogsOptions::<String> {
            stdout: true,
            stderr: true,
            tail: tail.to_string(),
            ..Default::default()
        };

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
        let options = LogsOptions::<String> {
            follow: true,
            stdout: true,
            stderr: true,
            ..Default::default()
        };
        let mut stream = self.client.logs(container_id, Some(options));
        while let Some(Ok(output)) = stream.next().await {
            match output {
                bollard::container::LogOutput::StdErr { message } => {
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

        let options = ListContainersOptions {
            filters,
            ..Default::default()
        };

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
                state: c.state.unwrap_or_default(),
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
        Docker::connect_with_local_defaults()
            .ok()
            .map(|client| {
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current()
                        .block_on(client.ping())
                        .is_ok()
                })
            })
            .unwrap_or(false)
    }

    fn build_exposed_ports(
        &self,
        config: &DockerContainerConfig,
    ) -> HashMap<String, HashMap<(), ()>> {
        let mut exposed = HashMap::new();
        for port in &config.ports {
            let key = format!("{}/{}", port.container_port, port.protocol);
            exposed.insert(key, HashMap::new());
        }
        exposed
    }

    fn build_port_bindings(&self, config: &DockerContainerConfig) -> PortMap {
        let mut bindings: PortMap = HashMap::new();
        for port in &config.ports {
            let key = format!("{}/{}", port.container_port, port.protocol);
            bindings.insert(
                key,
                Some(vec![PortBinding {
                    host_ip: Some("127.0.0.1".to_string()),
                    host_port: Some(port.host_port.to_string()),
                }]),
            );
        }
        bindings
    }

    fn build_binds(&self, config: &DockerContainerConfig) -> Vec<String> {
        config
            .volumes
            .iter()
            .map(|v| {
                if v.read_only {
                    format!("{}:{}:ro", v.host_path, v.container_path)
                } else {
                    format!("{}:{}", v.host_path, v.container_path)
                }
            })
            .collect()
    }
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
