pub mod events;
pub mod supervisor;
pub mod usage;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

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

pub struct StateStore {
    path: PathBuf,
}

impl StateStore {
    pub fn new() -> Result<Self> {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let path = PathBuf::from(home).join(".qontain").join("state.json");
        Self::with_path(path)
    }

    pub fn with_path(path: PathBuf) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        Ok(Self { path })
    }

    pub fn register_agent(&self, state: AgentState) -> Result<()> {
        let mut store = self.load()?;
        store.agents.insert(state.id.clone(), state);
        self.save(&store)
    }

    pub fn remove_agent(&self, id: &str) -> Result<()> {
        let mut store = self.load()?;
        store.agents.remove(id);
        self.save(&store)
    }

    pub fn list_agents(&self) -> Result<Vec<AgentState>> {
        let store = self.load()?;
        Ok(store.agents.into_values().collect())
    }

    pub fn get_agent(&self, id_or_name: &str) -> Result<Option<AgentState>> {
        let store = self.load()?;
        if let Some(agent) = store.agents.get(id_or_name) {
            return Ok(Some(agent.clone()));
        }
        for agent in store.agents.values() {
            if agent.name == id_or_name {
                return Ok(Some(agent.clone()));
            }
        }
        Ok(None)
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
        let store = self.load()?;
        let mut cleaned = StateFile {
            agents: HashMap::new(),
        };
        let mut removed = Vec::new();
        for (id, agent) in store.agents {
            // Externally-managed agents (pid 0, e.g. docker) are cleaned
            // up by their own manager on stop — never by /proc scanning.
            if agent.pid == 0 || self.is_agent_alive(agent.pid) {
                cleaned.agents.insert(id, agent);
            } else {
                removed.push(agent);
            }
        }
        self.save(&cleaned)?;
        Ok(removed)
    }

    fn load(&self) -> Result<StateFile> {
        if !self.path.exists() {
            return Ok(StateFile::default());
        }
        let content = fs::read_to_string(&self.path)?;
        let store: StateFile = serde_json::from_str(&content)
            .map_err(|e| anyhow::anyhow!("Corrupt state file: {}", e))?;
        Ok(store)
    }

    fn save(&self, store: &StateFile) -> Result<()> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

        let content = serde_json::to_string_pretty(store)?;
        // Unique tmp name per write: concurrent writers (other qontain
        // processes, or threads within one) must not interleave writes into a
        // shared tmp file (the rename is atomic, a shared tmp path is not).
        let tmp = self.path.with_extension(format!(
            "tmp.{}.{}",
            std::process::id(),
            WRITE_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(&tmp, &content)?;
        fs::rename(&tmp, &self.path)?;
        Ok(())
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
