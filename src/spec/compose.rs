use super::Budget;
use super::agent::{HealthCheck, IsolationType};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComposeSpec {
    #[serde(default = "default_version")]
    pub version: String,
    pub agents: BTreeMap<String, AgentService>,
    #[serde(default)]
    pub networks: HashMap<String, NetworkConfig>,
    /// Declared agent-to-agent channels: "researcher.findings -> coder".
    /// Messages flow ONLY along declared wires; everything else is denied.
    #[serde(default)]
    pub wires: Vec<WireSpec>,
}

/// One wire declaration: `from: researcher.findings` / `to: coder`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireSpec {
    /// Source as "agent.channel".
    pub from: String,
    /// Destination agent name.
    pub to: String,
    /// Optional JSON-Schema contract for payloads on this wire. When set,
    /// the broker rejects non-conforming messages with 422.
    #[serde(default)]
    pub schema: Option<serde_json::Value>,
}

impl WireSpec {
    /// Split "agent.channel" into (agent, channel).
    pub fn source_parts(&self) -> anyhow::Result<(&str, &str)> {
        self.from.split_once('.').ok_or_else(|| {
            anyhow::anyhow!("Wire 'from' must be 'agent.channel', got '{}'", self.from)
        })
    }
}

fn default_version() -> String {
    "1".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentService {
    pub image: Option<String>,
    pub build: Option<String>,
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default)]
    pub env: HashMap<String, String>,
    #[serde(default)]
    pub volumes: Vec<String>,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default)]
    pub networks: Vec<String>,
    #[serde(default)]
    pub budget: Option<Budget>,
    #[serde(default)]
    pub replicas: Option<u32>,
    /// Command to run inside the agent container.
    #[serde(default)]
    pub entrypoint: Option<String>,
    /// Readiness probe. When set, `compose up` waits for this endpoint to
    /// become healthy before starting agents that depend on this one.
    #[serde(default)]
    pub healthcheck: Option<HealthCheck>,
    /// Outbound hostname allowlist enforced by the egress broker (and the
    /// native backend's firewall). Empty means no external egress.
    #[serde(default)]
    pub outbound: Vec<String>,
    /// Sandbox for this agent. Defaults to `container` for compose agents.
    #[serde(default)]
    pub isolation: Option<IsolationType>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    #[serde(default = "default_driver")]
    pub driver: String,
    #[serde(default)]
    pub internal: bool,
}

fn default_driver() -> String {
    "bridge".to_string()
}

impl ComposeSpec {
    /// Relative volume host paths resolve against the compose file's
    /// directory, as in docker compose, not the caller's working directory.
    pub fn from_file(path: &str) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        let mut spec = Self::parse(&content)?;
        let base = std::path::Path::new(path)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        let base = std::fs::canonicalize(base).unwrap_or_else(|_| base.to_path_buf());
        for service in spec.agents.values_mut() {
            for volume in &mut service.volumes {
                let (host, rest) = volume.split_once(':').unwrap_or((volume.as_str(), ""));
                if std::path::Path::new(host).is_absolute() {
                    continue;
                }
                let resolved: std::path::PathBuf = base
                    .join(host)
                    .components()
                    .filter(|c| !matches!(c, std::path::Component::CurDir))
                    .collect();
                let resolved = resolved.to_string_lossy();
                *volume = if rest.is_empty() {
                    resolved.to_string()
                } else {
                    format!("{resolved}:{rest}")
                };
            }
        }
        Ok(spec)
    }

    pub fn parse(content: &str) -> anyhow::Result<Self> {
        let spec: ComposeSpec = serde_yaml::from_str(content)?;
        spec.validate()?;
        Ok(spec)
    }

    fn validate(&self) -> anyhow::Result<()> {
        if self.agents.is_empty() {
            anyhow::bail!("At least one agent must be defined");
        }

        let mut all_host_ports: HashSet<String> = HashSet::new();

        for (name, service) in &self.agents {
            if service.image.is_none() && service.build.is_none() {
                anyhow::bail!("Agent '{}' must specify either 'image' or 'build'", name);
            }
            // `replicas` is accepted in the schema but not yet implemented
            // (multi-replica needs per-replica names, ports, and networks).
            // Reject >1 loudly rather than silently starting a single agent
            // and misleading the operator into thinking N are running.
            if let Some(replicas) = service.replicas
                && replicas > 1
            {
                anyhow::bail!(
                    "Agent '{}' sets replicas={} but multi-replica is not yet supported; \
                     use separate agents instead",
                    name,
                    replicas
                );
            }
            for dep in &service.depends_on {
                if !self.agents.contains_key(dep) {
                    anyhow::bail!("Agent '{}' depends on '{}' which is not defined", name, dep);
                }
                if dep == name {
                    anyhow::bail!("Agent '{}' cannot depend on itself", name);
                }
            }
            for network in &service.networks {
                if !self.networks.contains_key(network) {
                    anyhow::bail!(
                        "Agent '{}' references network '{}' which is not defined",
                        name,
                        network
                    );
                }
            }
            for port_str in &service.ports {
                let parts: Vec<&str> = port_str.split(':').collect();
                if parts.len() != 2 {
                    anyhow::bail!(
                        "Invalid port mapping '{}' in agent '{}' (expected format 'host:container')",
                        port_str,
                        name
                    );
                }
                let host_port = parts[0];
                let container_port = parts[1];
                if host_port.parse::<u16>().is_err() {
                    anyhow::bail!(
                        "Invalid host port '{}' in agent '{}' (must be a number 1-65535)",
                        host_port,
                        name
                    );
                }
                if container_port.parse::<u16>().is_err() {
                    anyhow::bail!(
                        "Invalid container port '{}' in agent '{}' (must be a number 1-65535)",
                        container_port,
                        name
                    );
                }
                if !all_host_ports.insert(host_port.to_string()) {
                    anyhow::bail!("Duplicate host port '{}' in agent '{}'", host_port, name);
                }
            }
        }

        for wire in &self.wires {
            let (from_agent, channel) = wire.source_parts()?;
            if !self.agents.contains_key(from_agent) {
                anyhow::bail!(
                    "Wire '{}' references source agent '{}' which is not defined",
                    wire.from,
                    from_agent
                );
            }
            if !self.agents.contains_key(&wire.to) {
                anyhow::bail!(
                    "Wire '{}' references destination agent '{}' which is not defined",
                    wire.from,
                    wire.to
                );
            }
            if channel.is_empty() {
                anyhow::bail!("Wire '{}' has an empty channel name", wire.from);
            }
        }

        Ok(())
    }

    pub fn startup_order(&self) -> anyhow::Result<Vec<String>> {
        let mut order = Vec::new();
        let mut state: HashMap<&str, VisitState> = HashMap::new();

        for name in self.agents.keys() {
            self.visit(name, &mut state, &mut order)?;
        }

        Ok(order)
    }

    fn visit<'a>(
        &'a self,
        name: &'a str,
        state: &mut HashMap<&'a str, VisitState>,
        order: &mut Vec<String>,
    ) -> anyhow::Result<()> {
        match state.get(name) {
            Some(VisitState::InProgress) => {
                anyhow::bail!("Circular dependency detected involving '{}'", name);
            }
            Some(VisitState::Done) => return Ok(()),
            None => {}
        }

        state.insert(name, VisitState::InProgress);

        let service = &self.agents[name];
        for dep in &service.depends_on {
            self.visit(dep, state, order)?;
        }

        state.insert(name, VisitState::Done);
        order.push(name.to_string());
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum VisitState {
    InProgress,
    Done,
}
