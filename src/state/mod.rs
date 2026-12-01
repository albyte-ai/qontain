pub mod budget_store;
pub mod clock;
pub mod events;
pub mod paths;
pub mod store;
pub mod supervisor;
pub mod usage;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use store::JsonFileStore;

/// A running agent as recorded in the state file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentState {
    pub id: String,
    pub name: String,
    pub image: String,
    pub pid: u32,
    pub ports: Vec<(u16, u16)>,
    pub started_at: String,
    pub isolation: String,
    pub cgroup_path: Option<String>,
    pub container_ip: Option<String>,
    /// Start time of `pid` in clock ticks since boot (/proc/<pid>/stat field
    /// 22), so a recycled pid is never mistaken for the agent and signalled.
    /// None in records written before it existed.
    #[serde(default)]
    pub pid_start_time: Option<u64>,
    /// The budget the agent was started with, for `inspect`.
    #[serde(default)]
    pub budget: Option<crate::spec::Budget>,
    /// Per-start identifier tagging host resources the runtime creates for
    /// the agent (host firewall rules), so cleanup only touches its own.
    #[serde(default)]
    pub instance_id: Option<String>,
    /// What the agent was granted, for `inspect`. None in records written
    /// before it existed.
    #[serde(default)]
    pub grants: Option<AgentGrants>,
}

/// The outbound hosts, tools and MCP servers an agent was started with.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentGrants {
    /// Allowlisted hosts; a host with method or path rules is marked
    /// `(restricted)`.
    pub outbound: Vec<String>,
    pub tools: Vec<String>,
    pub mcp: Vec<McpGrant>,
}

/// Put before a stdio server's command where a URL server has its host.
const STDIO_HOST_PREFIX: &str = "stdio ";

/// One MCP server an agent may reach through the broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpGrant {
    pub name: String,
    /// The URL's host, or `stdio <command>` for a server qontain launches.
    pub host: String,
    pub tools: Vec<String>,
}

impl AgentGrants {
    /// The grants `spec` gives its agent.
    pub fn of(spec: &crate::spec::AgentSpec) -> Self {
        let outbound = spec
            .permissions
            .network
            .outbound
            .iter()
            .map(crate::spec::outbound::OutboundEntry::summary)
            .collect();
        let mcp = spec
            .permissions
            .mcp
            .iter()
            .map(|(name, server)| McpGrant {
                name: name.clone(),
                host: if server.is_stdio() {
                    format!("{STDIO_HOST_PREFIX}{}", server.command)
                } else {
                    reqwest::Url::parse(&server.url)
                        .map(|url| crate::spec::mcp::url_host(&url))
                        .unwrap_or_default()
                },
                tools: server.tool_names(),
            })
            .collect();
        Self {
            outbound,
            tools: spec.broker_tools(),
            mcp,
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StateFile {
    agents: HashMap<String, AgentState>,
}

/// The agents this host is running, shared by every qontain process.
pub struct StateStore {
    file: JsonFileStore<StateFile>,
}

impl StateStore {
    /// The store at `~/.qontain/state.json`.
    pub fn new() -> Result<Self> {
        Self::with_path(paths::qontain_dir()?.join("state.json"))
    }

    /// The store at `path`.
    pub fn with_path(path: PathBuf) -> Result<Self> {
        Ok(Self {
            file: JsonFileStore::new(path)?,
        })
    }

    /// Record an agent, replacing any record with its id.
    pub fn register_agent(&self, state: AgentState) -> Result<()> {
        self.file.update(|store| {
            store.agents.insert(state.id.clone(), state);
        })
    }

    /// Forget the agent with `id`; an unknown id is not an error.
    pub fn remove_agent(&self, id: &str) -> Result<()> {
        self.file.update(|store| {
            store.agents.remove(id);
        })
    }

    /// Every recorded agent.
    pub fn list_agents(&self) -> Result<Vec<AgentState>> {
        Ok(self.file.load()?.agents.into_values().collect())
    }

    /// The agent with this id, or else this name.
    pub fn get_agent(&self, id_or_name: &str) -> Result<Option<AgentState>> {
        let mut store = self.file.load()?;
        if let Some(agent) = store.agents.remove(id_or_name) {
            return Ok(Some(agent));
        }
        Ok(store.agents.into_values().find(|a| a.name == id_or_name))
    }
}

/// The process a stored pid may be signalled as, or `None` for 0 (docker
/// agents) and values above i32::MAX. Those would become kill(0, ..) or a
/// negative pid, which signal a whole process group, or every process for -1.
pub fn signal_target(pid: u32) -> Option<nix::unistd::Pid> {
    i32::try_from(pid)
        .ok()
        .filter(|&p| p > 0)
        .map(nix::unistd::Pid::from_raw)
}

/// Whether a process with `pid` exists. One owned by another user (signal
/// 0 refused with EPERM) exists too: treating it as gone would forget a
/// supervisor started with sudo while it still runs.
pub fn is_running(pid: u32) -> bool {
    signal_target(pid).is_some_and(|p| {
        matches!(
            nix::sys::signal::kill(p, None),
            Ok(()) | Err(nix::errno::Errno::EPERM)
        )
    })
}

#[cfg(test)]
mod tests;
