use super::Budget;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSpec {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,

    pub runtime: RuntimeConfig,
    pub model: String,

    #[serde(default)]
    pub tools: Vec<String>,

    #[serde(default)]
    pub ports: Vec<PortMapping>,

    #[serde(default)]
    pub permissions: Permissions,

    #[serde(default)]
    pub budget: Option<Budget>,

    #[serde(default)]
    pub env: HashMap<String, String>,

    #[serde(default)]
    pub volumes: Vec<String>,

    pub entrypoint: String,

    #[serde(default)]
    pub healthcheck: Option<HealthCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeConfig {
    pub base: String,
    #[serde(default = "default_isolation")]
    pub isolation: IsolationType,
    #[serde(default)]
    pub resources: ResourceLimits,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum IsolationType {
    #[default]
    MicroVM,
    Container,
    Wasm,
}

fn default_isolation() -> IsolationType {
    IsolationType::MicroVM
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceLimits {
    #[serde(default = "default_memory")]
    pub memory: String,
    #[serde(default = "default_cpus")]
    pub cpus: f32,
    #[serde(default)]
    pub gpu: bool,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            memory: default_memory(),
            cpus: default_cpus(),
            gpu: false,
        }
    }
}

fn default_memory() -> String {
    "512m".to_string()
}

fn default_cpus() -> f32 {
    1.0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortMapping {
    pub host: u16,
    pub container: u16,
    #[serde(default = "default_protocol")]
    pub protocol: PortProtocol,
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum PortProtocol {
    #[default]
    Http,
    Grpc,
    Tcp,
    Ws,
}

fn default_protocol() -> PortProtocol {
    PortProtocol::Http
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Permissions {
    #[serde(default)]
    pub network: NetworkPermissions,
    #[serde(default)]
    pub filesystem: FilesystemPermissions,
    #[serde(default)]
    pub tools_allowed: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkPermissions {
    #[serde(default)]
    pub outbound: Vec<String>,
    #[serde(default = "default_true")]
    pub deny_all_except_ports: bool,
}

impl Default for NetworkPermissions {
    fn default() -> Self {
        Self {
            outbound: Vec::new(),
            deny_all_except_ports: true,
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FilesystemPermissions {
    #[serde(default)]
    pub read: Vec<String>,
    #[serde(default)]
    pub write: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthCheck {
    pub endpoint: String,
    #[serde(default = "default_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    /// Total time to wait for the agent to become healthy at startup before
    /// failing the start (used by `compose up` to gate dependents).
    #[serde(default = "default_start_period")]
    pub start_period_secs: u64,
}

fn default_interval() -> u64 {
    30
}

fn default_timeout() -> u64 {
    5
}

fn default_start_period() -> u64 {
    60
}

const MAX_AGENT_NAME_LEN: usize = 63;

impl AgentSpec {
    pub fn from_file(path: &str) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        Self::parse(&content)
    }

    pub fn parse(content: &str) -> anyhow::Result<Self> {
        let spec: AgentSpec = serde_yaml::from_str(content)?;
        spec.validate()?;
        Ok(spec)
    }

    pub fn from_image(_image: &str) -> anyhow::Result<Self> {
        anyhow::bail!("Loading spec from image not yet implemented. Use --file flag.")
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.name.is_empty() {
            anyhow::bail!("Agent name is required");
        }
        if self.name.len() > MAX_AGENT_NAME_LEN {
            anyhow::bail!(
                "Agent name must be {} characters or fewer, got {}",
                MAX_AGENT_NAME_LEN,
                self.name.len()
            );
        }
        if !self
            .name
            .chars()
            .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
        {
            anyhow::bail!(
                "Agent name must contain only alphanumeric characters, hyphens, or underscores"
            );
        }
        if self.model.is_empty() {
            anyhow::bail!("Model is required");
        }
        if self.entrypoint.is_empty() {
            anyhow::bail!("Entrypoint is required");
        }
        if Path::new(&self.entrypoint).extension().is_none() {
            anyhow::bail!("Entrypoint must have a file extension");
        }

        self.validate_ports()?;
        self.validate_budget()?;

        Ok(())
    }

    fn validate_ports(&self) -> anyhow::Result<()> {
        let mut seen_host_ports = std::collections::HashSet::new();
        for port in &self.ports {
            if port.host == 0 {
                anyhow::bail!("Host port cannot be 0");
            }
            if port.container == 0 {
                anyhow::bail!("Container port cannot be 0");
            }
            if !seen_host_ports.insert(port.host) {
                anyhow::bail!("Duplicate host port: {}", port.host);
            }
        }
        Ok(())
    }

    fn validate_budget(&self) -> anyhow::Result<()> {
        if let Some(budget) = &self.budget {
            if let Some(cost) = budget.max_cost_usd
                && cost <= 0.0
            {
                anyhow::bail!("Budget max_cost_usd must be positive");
            }
            if let Some(tokens) = budget.max_tokens
                && tokens == 0
            {
                anyhow::bail!("Budget max_tokens must be greater than 0");
            }
        }
        Ok(())
    }
}
