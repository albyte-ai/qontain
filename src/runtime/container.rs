use crate::spec::AgentSpec;
use anyhow::Result;
use async_trait::async_trait;
use serde::Serialize;

#[derive(Debug, Clone)]
pub struct StartConfig {
    pub name: String,
    pub ports: Vec<String>,
    pub env: Vec<String>,
    pub network: Option<String>,
    pub detach: bool,
    /// Host-side egress broker port. When set (native isolation), all agent
    /// traffic to the broker virtual IP is redirected here, and standard
    /// LLM SDK base-URL env vars are injected so SDKs route through it.
    pub broker_port: Option<u16>,
    /// The broker itself, for backends that must open a listener where only
    /// the agent can reach it (docker on Linux: the agent network's gateway).
    pub broker: Option<BrokerHandle>,
}

#[derive(Clone)]
pub struct BrokerHandle(pub std::sync::Arc<crate::network::broker::EgressBroker>);

impl std::fmt::Debug for BrokerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BrokerHandle")
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentInstance {
    pub id: String,
    pub name: String,
    pub image: String,
    pub status: String,
    pub ports: Vec<PortInfo>,
    pub started_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PortInfo {
    pub host_port: u16,
    pub container_port: u16,
    pub protocol: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentInspectInfo {
    pub id: String,
    pub name: String,
    pub image: String,
    pub status: String,
    pub started_at: String,
    pub ports: Vec<PortInfo>,
    pub network_stats: NetworkStats,
    pub token_usage: TokenUsage,
    pub recent_tool_calls: Vec<ToolCallRecord>,
    pub budget: Option<crate::spec::Budget>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetworkStats {
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub active_connections: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct TokenUsage {
    pub total_tokens: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_cost: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolCallRecord {
    pub timestamp: String,
    pub tool_name: String,
    pub status: String,
}

#[async_trait]
pub trait Runtime: Send + Sync {
    async fn start_agent(&self, spec: &AgentSpec, config: &StartConfig) -> Result<String>;
    async fn stop_agent(&self, id_or_name: &str, force: bool, timeout: u64) -> Result<()>;
    async fn list_agents(&self, include_stopped: bool) -> Result<Vec<AgentInstance>>;
    async fn logs(
        &self,
        id_or_name: &str,
        follow: bool,
        tail: &str,
        ports_only: bool,
    ) -> Result<()>;
    async fn inspect(&self, id_or_name: &str) -> Result<AgentInspectInfo>;
    async fn attach(&self, container_id: &str) -> Result<()>;
}

impl AgentInstance {
    pub fn ports_display(&self) -> String {
        self.ports
            .iter()
            .map(|p| format!("{}:{}", p.host_port, p.container_port))
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub fn format_table_row(&self) -> String {
        format!(
            "{:<12} {:<20} {:<10} {:<15} {:<20}",
            &self.id[..self.id.len().min(12)],
            self.name,
            self.status,
            self.ports_display(),
            self.image,
        )
    }

    pub fn table_header() -> String {
        format!(
            "{:<12} {:<20} {:<10} {:<15} {:<20}",
            "ID", "NAME", "STATUS", "PORTS", "IMAGE"
        )
    }
}

impl AgentInspectInfo {
    pub fn format_summary(&self) -> String {
        format!(
            "Agent: {}\nID: {}\nImage: {}\nStatus: {}\nStarted: {}",
            self.name, self.id, self.image, self.status, self.started_at
        )
    }

    pub fn format_network(&self) -> String {
        format!(
            "=== Network ===\n  Ports: {:?}\n  Bytes In: {}\n  Bytes Out: {}\n  Connections: {}",
            self.ports,
            self.network_stats.bytes_in,
            self.network_stats.bytes_out,
            self.network_stats.active_connections
        )
    }

    pub fn format_usage(&self) -> String {
        format!(
            "=== Usage ===\n  Tokens Used: {}\n  Cost: ${:.4}\n  Budget Remaining: {}",
            self.token_usage.total_tokens,
            self.token_usage.total_cost,
            self.budget_remaining_display()
        )
    }

    pub fn format_tool_calls(&self) -> String {
        let mut out = String::from("=== Tool Calls ===");
        for call in &self.recent_tool_calls {
            out.push_str(&format!(
                "\n  [{}] {} -> {}",
                call.timestamp, call.tool_name, call.status
            ));
        }
        out
    }

    pub fn budget_remaining_display(&self) -> String {
        match &self.budget {
            Some(b) => {
                let mut parts = Vec::new();
                if let Some(max_tokens) = b.max_tokens {
                    let remaining = max_tokens.saturating_sub(self.token_usage.total_tokens);
                    parts.push(format!("{remaining} tokens"));
                }
                if let Some(max_cost) = b.max_cost_usd {
                    let remaining = (max_cost - self.token_usage.total_cost).max(0.0);
                    parts.push(format!("${remaining:.4}"));
                }
                if parts.is_empty() {
                    "unlimited".to_string()
                } else {
                    parts.join(", ")
                }
            }
            None => "unlimited".to_string(),
        }
    }
}

pub struct ContainerRuntime {
    #[cfg(feature = "docker")]
    docker: Option<qontain_docker::DockerBackend>,
    state: crate::state::StateStore,
    /// Live sandbox handles by agent id. Dropping one kills the agent and
    /// removes its veth, iptables rules and cgroup, so each must live until
    /// the agent is stopped.
    #[cfg(any(native_sandbox, krun_any))]
    sandboxes: std::sync::Mutex<std::collections::HashMap<String, Sandbox>>,
    /// What qontain holds for docker agents on internal networks: published
    /// ports, which docker cannot publish there, and the host firewall.
    /// Dropping an entry closes the listeners and removes the rules.
    #[cfg(feature = "docker")]
    docker_ports: std::sync::Mutex<std::collections::HashMap<String, DockerLockdown>>,
}

#[cfg(feature = "docker")]
#[derive(Default)]
struct DockerLockdown {
    _ports: Option<super::port_forward::PortForwarder>,
    #[cfg(target_os = "linux")]
    _firewall: Option<super::host_firewall::HostFirewall>,
}

/// A live native or microVM agent plus the loopback listeners that publish
/// its ports. Dropping it stops both.
#[cfg(any(native_sandbox, krun_any))]
enum Sandbox {
    #[cfg(native_sandbox)]
    Native {
        container: qontain_native::NativeContainer,
        _ports: super::port_forward::PortForwarder,
    },
    /// A vsock-only microVM run as a plain child process.
    #[cfg(krun_any)]
    Vm {
        vmm: VmmProcess,
        _ports: super::port_forward::PortForwarder,
    },
}

#[cfg(any(native_sandbox, krun_any))]
impl Sandbox {
    /// The agent's exit status once it has exited, reaping it.
    fn try_wait(&mut self) -> Result<Option<i32>> {
        match self {
            #[cfg(native_sandbox)]
            Sandbox::Native { container, .. } => container.try_wait(),
            #[cfg(krun_any)]
            Sandbox::Vm { vmm, .. } => vmm.try_wait(),
        }
    }
}

/// Kills and reaps the VMM when dropped, like NativeContainer.
#[cfg(krun_any)]
struct VmmProcess {
    child: std::process::Child,
    exited: bool,
}

#[cfg(krun_any)]
impl VmmProcess {
    fn try_wait(&mut self) -> Result<Option<i32>> {
        if self.exited {
            return Ok(Some(-1));
        }
        let status = self.child.try_wait()?;
        if let Some(status) = status {
            self.exited = true;
            use std::os::unix::process::ExitStatusExt;
            return Ok(Some(
                status
                    .code()
                    .or_else(|| status.signal().map(|s| 128 + s))
                    .unwrap_or(-1),
            ));
        }
        Ok(None)
    }
}

#[cfg(krun_any)]
impl Drop for VmmProcess {
    fn drop(&mut self) {
        if !self.exited {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[async_trait]
impl Runtime for ContainerRuntime {
    async fn start_agent(&self, spec: &AgentSpec, config: &StartConfig) -> Result<String> {
        tracing::info!(agent = %config.name, "Starting agent");
        if std::env::var("QONTAIN_MOCK_RUNTIME").is_ok_and(|v| v == "1") {
            let id = uuid::Uuid::new_v4().to_string();
            tracing::info!("Mock start: name={} id={}", config.name, id);
            return Ok(id);
        }

        #[cfg(feature = "docker")]
        {
            use crate::spec::agent::IsolationType;
            if spec.runtime.isolation == IsolationType::Container {
                return self.start_docker_agent(spec, config).await;
            }
        }

        #[cfg(krun_any)]
        if spec.runtime.isolation == crate::spec::agent::IsolationType::MicroVM
            && super::microvm::uses_vsock_network()
        {
            return self.start_vsock_microvm_agent(spec, config).await;
        }

        #[cfg(native_sandbox)]
        {
            use crate::spec::agent::IsolationType;
            if spec.runtime.isolation == IsolationType::MicroVM
                || spec.runtime.isolation == IsolationType::Container
            {
                let use_vm = spec.runtime.isolation == IsolationType::MicroVM && microvm_ready();
                if spec.runtime.isolation == IsolationType::MicroVM && !use_vm {
                    tracing::warn!(
                        agent = %config.name,
                        "isolation: microvm requested, but this build or host cannot run microVMs \
                         (needs the krun feature and /dev/kvm); running with native namespace \
                         isolation instead"
                    );
                }
                return self.start_native_agent(spec, config, use_vm).await;
            }
        }

        super::isolation::IsolationBackend::from_spec(spec)?;
        anyhow::bail!(
            "this build has no backend for isolation {:?}: native and microVM need Linux, \
             and on macOS qontain runs agents with `--features docker`",
            spec.runtime.isolation
        )
    }

    async fn stop_agent(&self, id_or_name: &str, force: bool, _timeout: u64) -> Result<()> {
        tracing::info!(agent = %id_or_name, force, "Stopping agent");

        if let Some(agent) = self.state.get_agent(id_or_name)? {
            // Docker-managed agent (pid 0): stop via the docker API. NEVER
            // signal pid 0 — kill(0, sig) signals the whole process group.
            if agent.pid == 0 {
                #[cfg(feature = "docker")]
                if let Some(docker) = &self.docker {
                    if force {
                        let _ = docker.kill(&agent.id).await;
                    } else {
                        let _ = docker.stop(&agent.id, _timeout as i64).await;
                    }
                    let _ = docker.remove(&agent.id, true).await;
                    self.docker_ports.lock().unwrap().remove(&agent.id);
                    // Tear down the per-agent isolation network (created in
                    // start_docker_agent as "qontain-<name>").
                    let _ = docker
                        .remove_network(&format!("qontain-{}", agent.name))
                        .await;
                }
                self.state.remove_agent(&agent.id)?;
                return Ok(());
            }

            let pid = crate::state::signal_target(agent.pid);
            #[cfg(any(native_sandbox, krun_any))]
            let mut sandbox = self.sandboxes.lock().unwrap().remove(&agent.id);
            #[cfg_attr(not(any(native_sandbox, krun_any)), allow(unused_mut))]
            let mut alive = || {
                // Our own sandbox's init is our child, and a zombie still
                // has a /proc entry, so poll it directly.
                #[cfg(any(native_sandbox, krun_any))]
                if let Some(s) = sandbox.as_mut() {
                    return matches!(s.try_wait(), Ok(None));
                }
                self.state.is_agent_alive(agent.pid)
            };
            if !force {
                if let Some(pid) = pid {
                    let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM);
                }
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(_timeout);
                while alive() && std::time::Instant::now() < deadline {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
            // Force stop, or the agent ignored SIGTERM until the deadline.
            if let Some(pid) = pid.filter(|_| alive()) {
                let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL);
            }
            #[cfg(any(native_sandbox, krun_any))]
            drop(sandbox);
            self.state.remove_agent(&agent.id)?;
            return Ok(());
        }

        #[cfg(feature = "docker")]
        if let Some(docker) = &self.docker {
            if force {
                docker.kill(id_or_name).await?;
            } else {
                docker.stop(id_or_name, _timeout as i64).await?;
            }
            return Ok(());
        }

        anyhow::bail!("Agent '{}' not found", id_or_name)
    }

    async fn list_agents(&self, _include_stopped: bool) -> Result<Vec<AgentInstance>> {
        self.state.cleanup_dead_agents()?;
        let agents = self.state.list_agents()?;

        if !agents.is_empty() {
            let mut result = Vec::with_capacity(agents.len());
            for a in agents {
                let status = if a.pid == 0 {
                    // Docker-managed: ask the daemon
                    if self.is_agent_running(&a.id).await.unwrap_or(false) {
                        "running".to_string()
                    } else {
                        "stopped".to_string()
                    }
                } else if self.state.is_agent_alive(a.pid) {
                    "running".to_string()
                } else {
                    "stopped".to_string()
                };
                result.push(AgentInstance {
                    id: a.id,
                    name: a.name,
                    image: a.image,
                    status,
                    ports: a
                        .ports
                        .iter()
                        .map(|(h, c)| PortInfo {
                            host_port: *h,
                            container_port: *c,
                            protocol: "tcp".to_string(),
                        })
                        .collect(),
                    started_at: a.started_at,
                });
            }
            return Ok(result);
        }

        #[cfg(feature = "docker")]
        if let Some(docker) = &self.docker {
            let containers = docker.list_running("managed-by=qontain").await?;
            return Ok(containers
                .into_iter()
                .map(|c| AgentInstance {
                    id: c.id,
                    name: c.name,
                    image: c.image,
                    status: c.status,
                    ports: vec![],
                    started_at: String::new(),
                })
                .collect());
        }

        Ok(Vec::new())
    }

    async fn logs(
        &self,
        _id_or_name: &str,
        _follow: bool,
        _tail: &str,
        _ports_only: bool,
    ) -> Result<()> {
        #[cfg(feature = "docker")]
        if let Some(docker) = &self.docker {
            let tail_n = _tail.parse::<u64>().unwrap_or(100);
            let lines = docker.logs(_id_or_name, tail_n).await?;
            for line in lines {
                println!("{}", line);
            }
            return Ok(());
        }

        println!("(no logs available - agent runtime not yet connected)");
        Ok(())
    }

    async fn inspect(&self, id_or_name: &str) -> Result<AgentInspectInfo> {
        if let Some(agent) = self.state.get_agent(id_or_name)? {
            let status = if self.state.is_agent_alive(agent.pid) {
                "running"
            } else {
                "stopped"
            };

            // Real numbers from the egress broker's usage store.
            let usage = crate::state::usage::UsageStore::new()
                .and_then(|store| store.get(&agent.name))
                .unwrap_or_default();

            return Ok(AgentInspectInfo {
                id: agent.id,
                name: agent.name.clone(),
                image: agent.image,
                status: status.to_string(),
                started_at: agent.started_at,
                ports: agent
                    .ports
                    .iter()
                    .map(|(h, c)| PortInfo {
                        host_port: *h,
                        container_port: *c,
                        protocol: "tcp".to_string(),
                    })
                    .collect(),
                network_stats: NetworkStats {
                    bytes_in: usage.bytes_in,
                    bytes_out: usage.bytes_out,
                    active_connections: 0,
                },
                token_usage: TokenUsage {
                    total_tokens: usage.total_tokens(),
                    prompt_tokens: usage.prompt_tokens,
                    completion_tokens: usage.completion_tokens,
                    total_cost: usage.cost_usd,
                },
                recent_tool_calls: vec![],
                budget: None,
            });
        }

        #[cfg(feature = "docker")]
        if let Some(docker) = &self.docker {
            let info = docker.inspect_container(id_or_name).await?;
            return Ok(AgentInspectInfo {
                id: info.id,
                name: info.name,
                image: info.image,
                status: info.status,
                started_at: info.started_at,
                ports: vec![],
                network_stats: NetworkStats {
                    bytes_in: 0,
                    bytes_out: 0,
                    active_connections: 0,
                },
                token_usage: TokenUsage {
                    total_tokens: 0,
                    prompt_tokens: 0,
                    completion_tokens: 0,
                    total_cost: 0.0,
                },
                recent_tool_calls: vec![],
                budget: None,
            });
        }

        anyhow::bail!("No running agent found")
    }

    async fn attach(&self, container_id: &str) -> Result<()> {
        println!("(attached - press Ctrl+C to stop)");
        // Native and microVM agents write to this terminal directly; a docker
        // agent's output has to be fetched from the daemon.
        #[cfg(feature = "docker")]
        if let Some(docker) = &self.docker
            && let Ok(Some(agent)) = self.state.get_agent(container_id)
            && agent.pid == 0
        {
            let docker = docker.clone();
            let id = container_id.to_string();
            tokio::spawn(async move { docker.stream_logs(&id).await });
        }
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let ctrl_c = tokio::signal::ctrl_c();
        tokio::pin!(ctrl_c);
        loop {
            tokio::select! {
                result = &mut ctrl_c => return result.map_err(Into::into),
                _ = sigterm.recv() => return Ok(()),
                _ = tokio::time::sleep(std::time::Duration::from_millis(500)) => {
                    if self.agent_exited(container_id).await {
                        return Ok(());
                    }
                }
            }
        }
    }
}

impl ContainerRuntime {
    async fn agent_exited(&self, id: &str) -> bool {
        #[cfg(any(native_sandbox, krun_any))]
        if let Some(sandbox) = self.sandboxes.lock().unwrap().get_mut(id) {
            return !matches!(sandbox.try_wait(), Ok(None));
        }
        !self.is_agent_running(id).await.unwrap_or(true)
    }

    /// Raw state record for an agent (includes container IP for broker
    /// policy registration). None for docker/mock agents not in state.
    pub fn agent_state(&self, id_or_name: &str) -> Result<Option<crate::state::AgentState>> {
        self.state.get_agent(id_or_name)
    }

    /// Liveness that understands both native (pid) and docker (pid 0)
    /// agents. Docker liveness is checked against the docker daemon.
    pub async fn is_agent_running(&self, id_or_name: &str) -> Result<bool> {
        let Some(agent) = self.state.get_agent(id_or_name)? else {
            return Ok(false);
        };

        if agent.pid != 0 {
            return Ok(self.state.is_agent_alive(agent.pid));
        }

        #[cfg(feature = "docker")]
        if let Some(docker) = &self.docker {
            if let Ok(info) = docker.inspect_container(&agent.id).await {
                return Ok(info.status.to_lowercase().contains("running"));
            }
            return Ok(false);
        }

        Ok(false)
    }

    pub async fn new() -> Result<Self> {
        let state = crate::state::StateStore::new()?;

        // Reconcile: prune dead agents from state AND sweep host resources
        // their crashed/SIGKILL'd runs leaked (native veth pairs that Drop
        // never got to clean). Without this, repeated crashes accumulate
        // orphaned qvh-* interfaces on the host.
        if let Ok(dead) = state.cleanup_dead_agents_returning() {
            #[cfg(native_sandbox)]
            for agent in &dead {
                if agent.isolation == "native" || agent.isolation == "microvm" {
                    let _ = qontain_native::cleanup_orphaned_veth(&agent.name);
                }
            }
            let _ = &dead; // used only under `native`
        }

        #[cfg(feature = "docker")]
        {
            let docker = qontain_docker::DockerBackend::connect().await.ok();
            if docker.is_some() {
                tracing::info!("Docker backend connected");
            }
            Ok(Self {
                docker,
                state,
                #[cfg(any(native_sandbox, krun_any))]
                sandboxes: Default::default(),
                docker_ports: Default::default(),
            })
        }

        #[cfg(not(feature = "docker"))]
        Ok(Self {
            state,
            #[cfg(any(native_sandbox, krun_any))]
            sandboxes: Default::default(),
        })
    }

    #[cfg(feature = "docker")]
    async fn start_docker_agent(&self, spec: &AgentSpec, config: &StartConfig) -> Result<String> {
        let docker = self
            .docker
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Docker daemon not available"))?;

        // Only append a default tag when the image reference doesn't already
        // carry one (e.g. "python:3.12-slim" or "worker:latest" pass through).
        let image = if spec.runtime.base.contains(':') {
            spec.runtime.base.clone()
        } else {
            format!("{}:latest", spec.runtime.base)
        };

        let ports: Vec<qontain_docker::PortMapping> = parse_port_args(&config.ports)?;

        let volumes: Vec<qontain_docker::VolumeMount> = spec
            .volumes
            .iter()
            .map(|v| {
                let (host_path, container_path, read_only) = crate::spec::agent::parse_volume(v);
                qontain_docker::VolumeMount {
                    host_path,
                    container_path,
                    read_only,
                }
            })
            .collect();

        let mut env: Vec<String> = config.env.clone();
        for (k, v) in &spec.env {
            env.push(format!("{}={}", k, v));
        }

        // On Linux a brokered agent gets an internal network: no route out,
        // and the broker listens on the network's gateway, the one host
        // address the agent can reach. Docker does not publish ports on
        // internal networks, so qontain publishes them itself. Docker
        // Desktop runs containers in a VM, so macOS keeps the default route.
        let lockdown = cfg!(target_os = "linux") && config.broker_port.is_some();
        let network_mode = if config.broker_port.is_some() {
            Some(docker.create_agent_network(&config.name, lockdown).await?)
        } else {
            config.network.clone()
        };
        let mut broker_host = "host.docker.internal".to_string();
        let mut lockdown_state = DockerLockdown::default();
        if lockdown
            && let (Some(network), Some(port), Some(broker)) =
                (&network_mode, config.broker_port, &config.broker)
        {
            let gateway = docker
                .network_gateway(network)
                .await?
                .ok_or_else(|| anyhow::anyhow!("network {network} has no gateway"))?;
            let ip: std::net::IpAddr = gateway.parse()?;
            let (_, listener) = broker.0.bind(std::net::SocketAddr::new(ip, port)).await?;
            tokio::spawn(async move {
                if let Err(e) = listener.serve().await {
                    tracing::error!(error = %e, "Egress broker listener exited");
                }
            });
            #[cfg(target_os = "linux")]
            if nix::unistd::geteuid().is_root() {
                let bridge = docker.network_bridge(network).await?;
                lockdown_state._firewall = Some(super::host_firewall::HostFirewall::lock(
                    &bridge, &gateway, port,
                )?);
            } else {
                eprintln!(
                    "warning: not running as root, so docker agent {} can reach services \
                     listening on this host; run qontain with sudo to block them",
                    config.name
                );
            }
            broker_host = gateway;
        }
        let ports = if lockdown { Vec::new() } else { ports };

        // Point standard LLM SDKs at the egress broker.
        let mut extra_hosts = Vec::new();
        if let Some(broker_port) = config.broker_port {
            let base = format!("http://{broker_host}:{broker_port}");
            env.push(format!(
                "ANTHROPIC_BASE_URL={}/egress/api.anthropic.com",
                base
            ));
            env.push(format!("OPENAI_BASE_URL={}/egress/api.openai.com/v1", base));
            env.push(format!("QONTAIN_EGRESS={}/egress", base));
            env.push(format!("QONTAIN_BROKER={}", base));
            if !lockdown {
                extra_hosts.push("host.docker.internal:host-gateway".to_string());
            }
        }

        let isolation = super::isolation::IsolationBackend::from_spec(spec)?;
        let (memory_bytes, cpu_quota) = match &isolation {
            super::isolation::IsolationBackend::Container(backend) => (
                Some((backend.memory_mb as i64) * 1024 * 1024),
                Some((backend.cpus * 100_000.0) as i64),
            ),
            _ => (None, None),
        };

        // Empty entrypoint -> no command override, the image's CMD runs.
        let command = if spec.entrypoint.is_empty() {
            vec![]
        } else {
            vec![spec.entrypoint.clone()]
        };

        let docker_config = qontain_docker::DockerContainerConfig {
            name: config.name.clone(),
            image: image.clone(),
            command,
            env,
            ports,
            volumes,
            memory_bytes,
            cpu_quota,
            network_mode,
            extra_hosts,
        };

        let container = match docker.create_and_start(&docker_config).await {
            Ok(container) => container,
            Err(e) => {
                if config.broker_port.is_some() {
                    let _ = docker
                        .remove_network(&format!("qontain-{}", config.name))
                        .await;
                }
                return Err(e);
            }
        };

        // Register in the state store so the orchestrator can look up the
        // container IP for broker policy registration, and so ps/inspect/
        // stop see docker agents uniformly with native ones.
        let info = docker.inspect_container(&container.id).await?;
        if lockdown && !config.ports.is_empty() {
            lockdown_state._ports = Some(
                super::port_forward::PortForwarder::start(
                    info.ip_address.parse()?,
                    &parse_port_pairs(&config.ports)?,
                )
                .await?,
            );
        }
        if lockdown {
            self.docker_ports
                .lock()
                .unwrap()
                .insert(container.id.clone(), lockdown_state);
        }
        self.state.register_agent(crate::state::AgentState {
            id: container.id.clone(),
            name: config.name.clone(),
            image,
            // Docker manages the process; no host pid to signal. PID 0 is
            // never alive, so liveness for docker agents is checked via
            // the docker branch, not /proc.
            pid: 0,
            ports: parse_port_pairs(&config.ports).unwrap_or_default(),
            started_at: chrono_now(),
            isolation: "docker".to_string(),
            cgroup_path: None,
            container_ip: if info.ip_address.is_empty() {
                None
            } else {
                Some(info.ip_address)
            },
        })?;

        tracing::info!(
            "Agent started in Docker: name={} id={}",
            config.name,
            container.id
        );

        Ok(container.id)
    }

    /// A vsock-only microVM run as a plain child process: the only microVM
    /// path on macOS, and opt-in on Linux (QONTAIN_MICROVM_NETWORK=vsock).
    /// The guest has no network device; `qontain-guest` relays the broker
    /// and published ports over vsock.
    #[cfg(krun_any)]
    async fn start_vsock_microvm_agent(
        &self,
        spec: &AgentSpec,
        config: &StartConfig,
    ) -> Result<String> {
        use super::microvm;
        anyhow::ensure!(
            microvm::microvm_supported(),
            "isolation: microvm needs a hypervisor (/dev/kvm on Linux)"
        );

        let (memory_mb, vcpus) = match super::isolation::IsolationBackend::from_spec(spec)? {
            super::isolation::IsolationBackend::MicroVM(vm) => (vm.memory_mb, vm.vcpus),
            _ => anyhow::bail!("not a microVM spec"),
        };
        let image_store = qontain_oci::ImageStore::new(&dirs_for_store()?)?;
        let rootfs = image_store.pull(&spec.runtime.base).await?;
        let helper = rootfs.join(microvm::GUEST_HELPER_PATH.trim_start_matches('/'));
        std::fs::create_dir_all(helper.parent().expect("helper path has a parent"))?;
        std::fs::copy(microvm::guest_helper()?, &helper)?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755))?;
        }

        let run_dir = microvm::run_dir(&config.name);
        std::fs::create_dir_all(&run_dir)?;
        let ports = parse_port_args_native(&config.ports)?;
        let mut vsock = Vec::new();
        let mut helper_args = Vec::new();
        let mut env: Vec<String> = config.env.clone();
        env.extend(spec.env.iter().map(|(k, v)| format!("{k}={v}")));
        if config.broker_port.is_some() {
            vsock.push(microvm::VsockMapping {
                port: microvm::BROKER_VSOCK_PORT,
                host_socket: microvm::broker_socket(&config.name)
                    .to_string_lossy()
                    .into_owned(),
                host_connects: false,
            });
            helper_args.extend([
                "--broker".to_string(),
                microvm::BROKER_VSOCK_PORT.to_string(),
            ]);
            let base = microvm::BROKER_GUEST_URL;
            env.push(format!(
                "ANTHROPIC_BASE_URL={base}/egress/api.anthropic.com"
            ));
            env.push(format!("OPENAI_BASE_URL={base}/egress/api.openai.com/v1"));
            env.push(format!("QONTAIN_EGRESS={base}/egress"));
            env.push(format!("QONTAIN_BROKER={base}"));
        }
        let env = with_image_env(qontain_oci::ImageStore::image_env(&rootfs), env);
        // Volumes are extra virtio-fs devices that qontain-guest mounts.
        let mut shares = Vec::new();
        for (i, volume) in spec.volumes.iter().enumerate() {
            let (host, guest, read_only) = crate::spec::agent::parse_volume(volume);
            let tag = format!("qontain{i}");
            let mode = if read_only { ":ro" } else { "" };
            helper_args.extend(["--mount".to_string(), format!("{tag}:{guest}{mode}")]);
            shares.push((tag, host));
        }
        let mut forwards = Vec::new();
        for (i, &(host_port, guest_port)) in ports.iter().enumerate() {
            let port = microvm::PUBLISH_VSOCK_BASE + i as u32;
            let socket = run_dir.join(format!("port-{guest_port}.sock"));
            let _ = std::fs::remove_file(&socket);
            vsock.push(microvm::VsockMapping {
                port,
                host_socket: socket.to_string_lossy().into_owned(),
                host_connects: true,
            });
            helper_args.extend(["--publish".to_string(), format!("{port}:{guest_port}")]);
            forwards.push((host_port, super::port_forward::Target::Unix(socket)));
        }
        helper_args.push("--exec".into());
        helper_args.push(spec.entrypoint.clone());

        let launch = microvm::VmLaunch {
            vcpus: vcpus.min(u32::from(u8::MAX)) as u8,
            memory_mb,
            root_path: rootfs.to_string_lossy().into_owned(),
            workdir: spec.workdir.clone().unwrap_or_else(|| "/".to_string()),
            exec_path: microvm::GUEST_HELPER_PATH.to_string(),
            args: helper_args,
            env,
            ports: vec![],
            volumes: vec![],
            vsock_ports: Some(vsock),
            writable: [
                rootfs.to_string_lossy().into_owned(),
                run_dir.to_string_lossy().into_owned(),
            ]
            .into_iter()
            .chain(shares.iter().map(|(_, host)| host.clone()))
            .collect(),
            shares,
            sandbox: microvm::sandbox_requested(),
        };
        let child = launch.command()?.spawn()?;
        let pid = child.id();
        let vmm = VmmProcess {
            child,
            exited: false,
        };
        let published = super::port_forward::PortForwarder::start_targets(&forwards).await?;

        let agent_id = pid.to_string();
        self.state.register_agent(crate::state::AgentState {
            id: agent_id.clone(),
            name: config.name.clone(),
            image: spec.runtime.base.clone(),
            pid,
            ports,
            started_at: chrono_now(),
            isolation: "microvm".to_string(),
            cgroup_path: None,
            container_ip: Some(microvm::attribution_addr(&config.name).ip().to_string()),
        })?;
        self.sandboxes.lock().unwrap().insert(
            agent_id.clone(),
            Sandbox::Vm {
                vmm,
                _ports: published,
            },
        );
        tracing::info!(agent = %config.name, pid, "Agent started in a vsock-only microVM");
        Ok(agent_id)
    }

    #[cfg(native_sandbox)]
    async fn start_native_agent(
        &self,
        spec: &AgentSpec,
        config: &StartConfig,
        use_vm: bool,
    ) -> Result<String> {
        if std::env::var("QONTAIN_MOCK_RUNTIME").is_ok_and(|v| v == "1") {
            let id = uuid::Uuid::new_v4().to_string();
            tracing::info!("Mock native start: name={} id={}", config.name, id);
            return Ok(id);
        }
        anyhow::ensure!(
            nix::unistd::geteuid().is_root(),
            "the native sandbox and microVMs on Linux need root (cgroups, network \
             namespaces and iptables): run qontain with sudo"
        );

        let isolation = super::isolation::IsolationBackend::from_spec(spec)?;

        let (memory_mb, cpus) = match &isolation {
            super::isolation::IsolationBackend::MicroVM(vm) => (vm.memory_mb, vm.vcpus as f32),
            super::isolation::IsolationBackend::Container(c) => (c.memory_mb, c.cpus),
            super::isolation::IsolationBackend::Wasm(_) => (256, 1.0),
        };

        // Pull OCI image and get rootfs
        let store_path = dirs_for_store()?;
        let image_store = qontain_oci::ImageStore::new(&store_path)?;
        let rootfs_path = image_store.pull(&spec.runtime.base).await?;

        // Parse port mappings
        let ports: Vec<(u16, u16)> = parse_port_args_native(&config.ports)?;

        // Build environment
        let mut env: Vec<String> = config.env.clone();
        for (k, v) in &spec.env {
            env.push(format!("{}={}", k, v));
        }

        // Point standard LLM SDKs at the egress broker. The broker URL uses
        // a fixed virtual IP that per-container iptables DNAT to the host.
        if config.broker_port.is_some() {
            let base = format!("http://{}", qontain_native::BROKER_VIRTUAL_IP);
            env.push(format!(
                "ANTHROPIC_BASE_URL={}/egress/api.anthropic.com",
                base
            ));
            env.push(format!("OPENAI_BASE_URL={}/egress/api.openai.com/v1", base));
            env.push(format!("QONTAIN_EGRESS={}/egress", base));
            env.push(format!("QONTAIN_BROKER={}", base));
        }
        let env = with_image_env(qontain_oci::ImageStore::image_env(&rootfs_path), env);

        // Build volumes
        let volumes: Vec<(String, String, bool)> = spec
            .volumes
            .iter()
            .map(|v| crate::spec::agent::parse_volume(v))
            .collect();

        let allowed_outbound = spec.permissions.network.direct.clone();

        let root_path = rootfs_path.to_string_lossy().to_string();
        #[cfg(krun_sandbox)]
        let vmm = if use_vm {
            Some(microvm_launch(&root_path, spec, memory_mb, &env, &ports)?)
        } else {
            None
        };
        #[cfg(not(krun_sandbox))]
        let vmm: Option<qontain_native::VmmLaunch> = None;
        let cgroup_memory_mb = if vmm.is_some() {
            memory_mb + VMM_MEMORY_OVERHEAD_MB
        } else {
            memory_mb
        };

        let native_config = qontain_native::NativeContainerConfig {
            name: config.name.clone(),
            root_path,
            entrypoint: spec.entrypoint.clone(),
            args: vec![],
            env,
            workdir: spec.workdir.clone().unwrap_or_else(|| "/".to_string()),
            memory_bytes: (cgroup_memory_mb as u64) * 1024 * 1024,
            cpu_millicores: (cpus * 1000.0) as u32,
            pids_max: 256,
            ports,
            volumes,
            allowed_outbound,
            broker_port: config.broker_port,
            vmm,
        };

        let container = qontain_native::NativeContainer::start(&native_config)?;
        let agent_ip: std::net::IpAddr = container.container_ip().parse()?;
        let ports =
            super::port_forward::PortForwarder::start(agent_ip, &native_config.ports).await?;

        let agent_id = container.pid.to_string();

        self.state.register_agent(crate::state::AgentState {
            id: agent_id.clone(),
            name: config.name.clone(),
            image: spec.runtime.base.clone(),
            pid: container.pid,
            ports: parse_port_args_native(&config.ports).unwrap_or_default(),
            started_at: chrono_now(),
            isolation: if use_vm { "microvm" } else { "native" }.to_string(),
            cgroup_path: Some(container.cgroup.path().to_string_lossy().to_string()),
            container_ip: Some(container.container_ip().to_string()),
        })?;

        tracing::info!(
            "Agent started natively: name={} pid={}",
            config.name,
            container.pid
        );

        self.sandboxes.lock().unwrap().insert(
            agent_id.clone(),
            Sandbox::Native {
                container,
                _ports: ports,
            },
        );

        Ok(agent_id)
    }
}

/// Guest RAM is allocated inside the sandbox's cgroup, so the cgroup needs
/// headroom for the VMM's own threads and virtio buffers on top of it.
#[cfg(native_sandbox)]
const VMM_MEMORY_OVERHEAD_MB: u32 = 256;

#[cfg(krun_sandbox)]
fn microvm_ready() -> bool {
    super::microvm::microvm_supported()
}

#[cfg(all(native_sandbox, not(krun_sandbox)))]
fn microvm_ready() -> bool {
    false
}

#[cfg(krun_sandbox)]
fn microvm_launch(
    root_path: &str,
    spec: &AgentSpec,
    memory_mb: u32,
    env: &[String],
    ports: &[(u16, u16)],
) -> Result<qontain_native::VmmLaunch> {
    let launch = super::microvm::VmLaunch {
        vcpus: (spec.runtime.resources.cpus.ceil() as u8).max(1),
        memory_mb,
        root_path: root_path.to_string(),
        workdir: spec.workdir.clone().unwrap_or_else(|| "/".to_string()),
        exec_path: spec.entrypoint.clone(),
        args: vec![],
        env: env.to_vec(),
        ports: ports.iter().map(|&(_, guest)| guest).collect(),
        volumes: vec![],
        vsock_ports: None,
        shares: vec![],
        sandbox: false,
        writable: vec![],
    };
    launch.into_vmm()
}

/// The image's configured environment under the agent's own: an agent
/// variable replaces the image's variable of the same name. Without a PATH
/// from either, Docker's default applies.
#[cfg(any(native_sandbox, krun_any))]
fn with_image_env(image: Vec<String>, agent: Vec<String>) -> Vec<String> {
    const DEFAULT_PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    let key = |entry: &String| entry.split('=').next().unwrap_or_default().to_string();
    let overridden: std::collections::HashSet<String> = agent.iter().map(key).collect();
    let mut env: Vec<String> = image
        .into_iter()
        .filter(|entry| !overridden.contains(&key(entry)))
        .chain(agent)
        .collect();
    if !env.iter().any(|entry| key(entry) == "PATH") {
        env.insert(0, DEFAULT_PATH.to_string());
    }
    env
}

/// Parse "host:container" port args into pairs, skipping malformed entries.
#[cfg(feature = "docker")]
fn parse_port_pairs(port_args: &[String]) -> Result<Vec<(u16, u16)>> {
    let mut ports = Vec::new();
    for arg in port_args {
        if let Some((h, c)) = arg.split_once(':')
            && let (Ok(host), Ok(container)) = (h.parse::<u16>(), c.parse::<u16>())
        {
            ports.push((host, container));
        }
    }
    Ok(ports)
}

#[cfg(any(native_sandbox, krun_any, feature = "docker"))]
fn chrono_now() -> String {
    let duration = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    format!("{}", duration.as_secs())
}

pub fn dirs_for_store() -> Result<std::path::PathBuf> {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    let path = std::path::PathBuf::from(home)
        .join(".qontain")
        .join("images");
    Ok(path)
}

#[cfg(any(native_sandbox, krun_any))]
fn parse_port_args_native(port_args: &[String]) -> Result<Vec<(u16, u16)>> {
    let mut ports = Vec::new();
    for arg in port_args {
        let parts: Vec<&str> = arg.split(':').collect();
        if parts.len() != 2 {
            anyhow::bail!("Invalid port mapping '{}' (expected host:container)", arg);
        }
        let host_port: u16 = parts[0]
            .parse()
            .map_err(|_| anyhow::anyhow!("Invalid host port '{}' in '{}'", parts[0], arg))?;
        let container_port: u16 = parts[1]
            .parse()
            .map_err(|_| anyhow::anyhow!("Invalid container port '{}' in '{}'", parts[1], arg))?;
        if host_port == 0 {
            anyhow::bail!("Host port cannot be 0 in '{}'", arg);
        }
        if container_port == 0 {
            anyhow::bail!("Container port cannot be 0 in '{}'", arg);
        }
        ports.push((host_port, container_port));
    }
    Ok(ports)
}

#[cfg(feature = "docker")]
fn parse_port_args(port_args: &[String]) -> Result<Vec<qontain_docker::PortMapping>> {
    let mut ports = Vec::new();
    for arg in port_args {
        let parts: Vec<&str> = arg.split(':').collect();
        if parts.len() != 2 {
            anyhow::bail!("Invalid port mapping '{}' (expected host:container)", arg);
        }
        let host_port: u16 = parts[0]
            .parse()
            .map_err(|_| anyhow::anyhow!("Invalid host port '{}' in '{}'", parts[0], arg))?;
        let container_port: u16 = parts[1]
            .parse()
            .map_err(|_| anyhow::anyhow!("Invalid container port '{}' in '{}'", parts[1], arg))?;
        ports.push(qontain_docker::PortMapping {
            host_port,
            container_port,
            protocol: "tcp".to_string(),
        });
    }
    Ok(ports)
}

#[cfg(test)]
mod tests {
    #[cfg(any(native_sandbox, krun_any))]
    #[test]
    fn agent_env_overrides_the_image_env() {
        let env = super::with_image_env(
            vec!["PATH=/usr/local/bin:/usr/bin".into(), "LANG=C.UTF-8".into()],
            vec!["LANG=en_US.UTF-8".into(), "QONTAIN_BROKER=x".into()],
        );
        assert_eq!(
            env,
            [
                "PATH=/usr/local/bin:/usr/bin",
                "LANG=en_US.UTF-8",
                "QONTAIN_BROKER=x"
            ]
        );
        let env = super::with_image_env(vec![], vec!["A=1".into()]);
        assert!(
            env[0].starts_with("PATH=/usr/local/sbin:/usr/local/bin:"),
            "{env:?}"
        );
        assert_eq!(env[1], "A=1");
    }

    #[test]
    fn chrono_now_returns_epoch_seconds() {
        let now = super::chrono_now();
        let parsed: u64 = now.parse().unwrap();
        assert!(parsed > 1_700_000_000); // after Nov 2023
    }

    #[test]
    fn dirs_for_store_is_under_home() {
        let path = super::dirs_for_store().unwrap();
        assert!(path.ends_with(".qontain/images"));
    }

    #[cfg(native_sandbox)]
    mod native_ports {
        use super::super::parse_port_args_native;

        #[test]
        fn parses_valid_mappings() {
            let ports = parse_port_args_native(&["8080:80".into(), "9000:9000".into()]).unwrap();
            assert_eq!(ports, vec![(8080, 80), (9000, 9000)]);
        }

        #[test]
        fn rejects_missing_colon() {
            assert!(parse_port_args_native(&["8080".into()]).is_err());
        }

        #[test]
        fn rejects_non_numeric_host_port() {
            assert!(parse_port_args_native(&["abc:80".into()]).is_err());
        }

        #[test]
        fn rejects_non_numeric_container_port() {
            assert!(parse_port_args_native(&["80:xyz".into()]).is_err());
        }

        #[test]
        fn rejects_zero_ports() {
            assert!(parse_port_args_native(&["0:80".into()]).is_err());
            assert!(parse_port_args_native(&["80:0".into()]).is_err());
        }

        #[test]
        fn empty_input_gives_empty_output() {
            assert!(parse_port_args_native(&[]).unwrap().is_empty());
        }
    }

    #[cfg(feature = "docker")]
    mod docker_ports {
        use super::super::parse_port_args;

        #[test]
        fn parses_valid_mappings() {
            let ports = parse_port_args(&["8080:80".into()]).unwrap();
            assert_eq!(ports.len(), 1);
            assert_eq!(ports[0].host_port, 8080);
            assert_eq!(ports[0].container_port, 80);
        }

        #[test]
        fn rejects_bad_format() {
            assert!(parse_port_args(&["nope".into()]).is_err());
        }
    }
}

pub struct MockRuntime {
    pub agents: Vec<AgentInstance>,
    pub inspect_result: Option<AgentInspectInfo>,
}

#[async_trait]
impl Runtime for MockRuntime {
    async fn start_agent(&self, _spec: &AgentSpec, _config: &StartConfig) -> Result<String> {
        Ok(uuid::Uuid::new_v4().to_string())
    }

    async fn stop_agent(&self, _id_or_name: &str, _force: bool, _timeout: u64) -> Result<()> {
        Ok(())
    }

    async fn list_agents(&self, _include_stopped: bool) -> Result<Vec<AgentInstance>> {
        Ok(self.agents.clone())
    }

    async fn logs(
        &self,
        _id_or_name: &str,
        _follow: bool,
        _tail: &str,
        _ports_only: bool,
    ) -> Result<()> {
        Ok(())
    }

    async fn inspect(&self, _id_or_name: &str) -> Result<AgentInspectInfo> {
        match &self.inspect_result {
            Some(info) => Ok(info.clone()),
            None => anyhow::bail!("No running agent found"),
        }
    }

    async fn attach(&self, _container_id: &str) -> Result<()> {
        Ok(())
    }
}
