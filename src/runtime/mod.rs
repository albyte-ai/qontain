//! Agent runtime: starts agents in a native sandbox, a microVM or a docker
//! container, keeps the handles that hold them alive, and stops them.

pub mod agent_env;
mod backend;
pub mod broker_session;
pub mod budget_monitor;
pub mod container;
pub mod healthcheck;
pub mod image;
pub mod isolation;
pub mod logs;
pub mod mcp_servers;
#[cfg(krun_any)]
pub mod microvm;
mod names;
pub mod orchestrator;
pub mod paths;
pub mod port_forward;
pub mod process;
mod reconcile;
mod rootfs;
mod sandbox_registry;
pub mod signals;
mod spawner;
pub mod testing;
pub mod types;

pub use container::ContainerRuntime;
pub use paths::RuntimePaths;
pub use types::{AgentInspectInfo, AgentInstance, PortInfo};

use crate::spec::AgentSpec;
use crate::state::AgentState;
use anyhow::Result;
use async_trait::async_trait;

/// Refuse a spec this host cannot start before anything is started for it
/// (broker, state, output). A no-op under the mock runtime.
pub fn preflight(spec: &AgentSpec) -> Result<()> {
    if crate::mode::mock_runtime() {
        return Ok(());
    }
    backend::preflight(spec)?;
    mcp_servers::preflight(spec)
}

/// How one agent is started, besides its spec.
#[derive(Debug, Clone)]
pub struct StartConfig {
    /// The agent's name, unique among live agents.
    pub name: String,
    /// `host:container` port mappings to publish.
    pub ports: Vec<String>,
    /// `KEY=VALUE` variables from the invocation (`run -e`, compose `env:`).
    pub env: Vec<String>,
    /// The docker network an unbrokered docker agent joins.
    pub network: Option<String>,
    /// The run's egress broker. When set, the agent's traffic is routed
    /// through it and standard LLM SDK base-URL variables point at it.
    pub broker: Option<BrokerHandle>,
    /// A usage file whose record of this agent is cleared once its name is
    /// claimed, so a new run starts its budget from zero and a refused
    /// duplicate never touches the live agent's usage.
    pub reset_usage: Option<std::path::PathBuf>,
}

/// The egress broker an agent is started against, and the port it serves
/// on, which is where the agent's sandbox sends it traffic.
#[derive(Clone)]
pub struct BrokerHandle {
    pub broker: std::sync::Arc<crate::network::broker::EgressBroker>,
    pub port: u16,
    /// The token the broker requires, which the agent is given as
    /// QONTAIN_BROKER_TOKEN.
    pub token: Option<String>,
}

impl std::fmt::Debug for BrokerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrokerHandle")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

/// Starts, watches and stops agents.
#[async_trait]
pub trait Runtime: Send + Sync {
    /// Start an agent; returns its id.
    async fn start_agent(&self, spec: &AgentSpec, config: &StartConfig) -> Result<String>;
    /// Stop an agent: SIGTERM, then after `timeout` seconds SIGKILL; at
    /// once with `force`.
    async fn stop_agent(&self, id_or_name: &str, force: bool, timeout: u64) -> Result<()>;
    /// Running agents, and with `include_stopped` the exited ones on record.
    async fn list_agents(&self, include_stopped: bool) -> Result<Vec<AgentInstance>>;
    async fn inspect(&self, id_or_name: &str) -> Result<AgentInspectInfo>;
    /// Follow the agent until it exits or SIGINT/SIGTERM arrives.
    async fn attach(&self, container_id: &str) -> Result<()>;

    /// The agent's state record, which carries its sandbox address for
    /// broker attribution. None when the runtime keeps no records.
    fn agent_state(&self, _id_or_name: &str) -> Result<Option<AgentState>> {
        Ok(None)
    }

    /// Whether the agent is still running. An exited agent that has not
    /// been reaped yet is not running.
    async fn is_agent_running(&self, _id_or_name: &str) -> Result<bool> {
        Ok(false)
    }

    /// The last `tail` lines a docker agent's container wrote. Agents in a
    /// native sandbox or microVM have no runtime-held log: detached ones
    /// write theirs to a file the CLI reads.
    async fn container_logs(&self, id_or_name: &str, _tail: usize) -> Result<Vec<String>> {
        anyhow::bail!("this runtime keeps no container logs for {id_or_name}")
    }

    /// Freeze the agent in place, e.g. when its budget is exceeded.
    async fn pause_agent(&self, id_or_name: &str) -> Result<()> {
        anyhow::bail!("this runtime cannot pause agent {id_or_name}")
    }

    /// Undo `pause_agent`.
    async fn resume_agent(&self, id_or_name: &str) -> Result<()> {
        anyhow::bail!("this runtime cannot resume agent {id_or_name}")
    }
}

/// What the budget monitor needs from a runtime.
#[async_trait]
pub trait AgentControl: Send + Sync {
    async fn is_running(&self, id: &str) -> Result<bool>;
    async fn pause(&self, id: &str) -> Result<()>;
    /// Stop at once, without a grace period.
    async fn stop(&self, id: &str) -> Result<()>;
}

/// Budget enforcement through a shared runtime.
pub struct RuntimeControl(pub std::sync::Arc<dyn Runtime>);

#[async_trait]
impl AgentControl for RuntimeControl {
    async fn is_running(&self, id: &str) -> Result<bool> {
        self.0.is_agent_running(id).await
    }

    async fn pause(&self, id: &str) -> Result<()> {
        self.0.pause_agent(id).await
    }

    async fn stop(&self, id: &str) -> Result<()> {
        self.0.stop_agent(id, true, 0).await
    }
}

#[async_trait]
impl AgentControl for ContainerRuntime {
    async fn is_running(&self, id: &str) -> Result<bool> {
        self.is_agent_running(id).await
    }

    async fn pause(&self, id: &str) -> Result<()> {
        self.pause_agent(id).await
    }

    async fn stop(&self, id: &str) -> Result<()> {
        self.stop_agent(id, true, 0).await
    }
}

/// Seconds since the Unix epoch.
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Aborts a task when dropped, so a listener's lifetime is tied to its
/// owner.
#[derive(Debug)]
pub struct AbortOnDrop(pub tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod tests;
