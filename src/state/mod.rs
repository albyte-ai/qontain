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
    pub fn new() -> Result<Self> {
        Self::with_path(paths::qontain_dir()?.join("state.json"))
    }

    pub fn with_path(path: PathBuf) -> Result<Self> {
        Ok(Self {
            file: JsonFileStore::new(path)?,
        })
    }

    pub fn register_agent(&self, state: AgentState) -> Result<()> {
        self.file.update(|store| {
            store.agents.insert(state.id.clone(), state);
        })
    }

    pub fn remove_agent(&self, id: &str) -> Result<()> {
        self.file.update(|store| {
            store.agents.remove(id);
        })
    }

    pub fn list_agents(&self) -> Result<Vec<AgentState>> {
        Ok(self.file.load()?.agents.into_values().collect())
    }

    pub fn get_agent(&self, id_or_name: &str) -> Result<Option<AgentState>> {
        let mut store = self.file.load()?;
        if let Some(agent) = store.agents.remove(id_or_name) {
            return Ok(Some(agent));
        }
        Ok(store.agents.into_values().find(|a| a.name == id_or_name))
    }

    pub fn is_agent_alive(&self, pid: u32) -> bool {
        // pid 0 marks externally-managed agents (docker); their liveness
        // is determined by their manager. kill(pid, 0) works on every Unix,
        // and EPERM still means the process exists.
        signal_target(pid).is_some_and(|pid| match nix::sys::signal::kill(pid, None) {
            Ok(()) => true,
            Err(e) => e == nix::errno::Errno::EPERM,
        })
    }

    pub fn cleanup_dead_agents(&self) -> Result<()> {
        self.cleanup_dead_agents_returning()?;
        Ok(())
    }

    /// Prune dead agents from the state file and return the ones removed, so
    /// the caller can reconcile any host resources they leaked (native
    /// backend veth/iptables that `Drop` couldn't clean on a crash/SIGKILL).
    pub fn cleanup_dead_agents_returning(&self) -> Result<Vec<AgentState>> {
        self.file.update(|store| {
            let (keep, removed): (HashMap<_, _>, HashMap<_, _>) = std::mem::take(&mut store.agents)
                .into_iter()
                // Externally-managed agents (pid 0, e.g. docker) are
                // cleaned up by their own manager, never by pid probing.
                .partition(|(_, a)| a.pid == 0 || self.is_agent_alive(a.pid));
            store.agents = keep;
            removed.into_values().collect()
        })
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

#[cfg(test)]
mod signal_target_tests {
    use super::signal_target;

    #[test]
    fn only_positive_i32_pids_are_signalled() {
        assert_eq!(signal_target(0), None);
        assert_eq!(
            signal_target(u32::MAX),
            None,
            "would be kill(-1): every process"
        );
        assert_eq!(
            signal_target(u32::MAX - 1),
            None,
            "would be a process group"
        );
        assert_eq!(signal_target(i32::MAX as u32 + 1), None);
        assert_eq!(signal_target(42).map(|p| p.as_raw()), Some(42));
    }
}
