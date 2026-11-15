//! Sweeping up what crashed or SIGKILLed runs left on the host: state
//! records of dead agents, their run directories, veths, cgroups and host
//! firewall rules.
//!
//! Runs under `NamesLock`, so no agent can be between "claimed" and
//! "registered" unseen, and only ever removes what belongs to no live agent
//! or live claim: a dead agent's name may already belong to a new one.
//!
//! Docker networks are not swept: qontain-docker has no way to list the
//! networks qontain created (by label).

use crate::runtime::backend;
use crate::runtime::names::NameReservation;
use crate::state::AgentState;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// A cgroup named this plus an agent's name belongs to the agent's VMM.
const VMM_CGROUP_PREFIX: &str = "vm-";

/// What belongs to live agents and live claims.
#[derive(Debug, Default)]
pub(crate) struct Live {
    pub names: HashSet<String>,
    pub instances: HashSet<String>,
}

impl Live {
    pub(crate) fn collect<'a>(
        agents: impl IntoIterator<Item = &'a AgentState>,
        run_root: &Path,
    ) -> Self {
        let mut live = Self::default();
        for agent in agents {
            live.names.insert(agent.name.clone());
            live.instances.extend(agent.instance_id.clone());
        }
        for (name, claim) in NameReservation::live_claims(run_root) {
            live.names.insert(name);
            live.instances.insert(claim.instance_id);
        }
        live
    }

    /// Whether a run directory of this name belongs to no live agent.
    /// Dot-names are the runtime's own (the names lock and claims).
    fn is_stale_run_dir(&self, name: &str) -> bool {
        !name.starts_with('.') && !self.names.contains(name)
    }

    /// Whether a cgroup of this name belongs to no live agent or its VMM.
    fn is_stale_cgroup(&self, name: &str) -> bool {
        let agent = name.strip_prefix(VMM_CGROUP_PREFIX).unwrap_or(name);
        !self.names.contains(agent) && !self.names.contains(name)
    }

    /// Whether a dead agent's veth is left to remove: it had one (native
    /// and microVM agents) and no live agent has taken its name, and so
    /// the veth's.
    fn owns_orphaned_veth(&self, dead: &AgentState) -> bool {
        [backend::RECORDED_NATIVE, backend::RECORDED_MICROVM].contains(&dead.isolation.as_str())
            && !self.names.contains(&dead.name)
    }
}

/// The subdirectories of `dir` with UTF-8 names, by name.
fn subdirectories(dir: &Path) -> Vec<(String, PathBuf)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| Some((e.file_name().into_string().ok()?, e.path())))
        .collect()
}

/// Run directories under `run_root` that no live agent owns.
pub(crate) fn stale_run_dirs(run_root: &Path, live: &Live) -> Vec<PathBuf> {
    subdirectories(run_root)
        .into_iter()
        .filter(|(name, _)| live.is_stale_run_dir(name))
        .map(|(_, path)| path)
        .collect()
}

/// Remove host leftovers of `dead` agents and anything else no live agent
/// owns. Blocking; best effort.
pub(crate) fn sweep(run_root: &Path, live: &Live, dead: &[AgentState]) {
    for dir in stale_run_dirs(run_root, live) {
        tracing::info!(dir = %dir.display(), "Removing a dead agent's run directory");
        crate::runtime::rootfs::remove_run_dir(&dir);
    }
    for agent in dead.iter().filter(|agent| live.owns_orphaned_veth(agent)) {
        remove_veth(&agent.name);
    }
    #[cfg(target_os = "linux")]
    if nix::unistd::geteuid().is_root() {
        sweep_privileged(live);
    }
}

#[cfg(native_sandbox)]
fn remove_veth(agent: &str) {
    let _ = qontain_native::cleanup_orphaned_veth(agent);
}

#[cfg(not(native_sandbox))]
fn remove_veth(_agent: &str) {}

/// What only root can remove: cgroups and host firewall rules.
#[cfg(target_os = "linux")]
fn sweep_privileged(live: &Live) {
    sweep_cgroups(
        Path::new(crate::runtime::process::cgroup::QONTAIN_CGROUP_ROOT),
        live,
    );
    #[cfg(feature = "docker")]
    backend::docker::host_firewall::remove_stale(|tag| live.instances.contains(tag));
}

/// Remove the empty cgroups of agents that are not live. `rmdir` refuses a
/// cgroup that still has processes.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn sweep_cgroups(root: &Path, live: &Live) {
    for dir in stale_cgroups(root, live) {
        if std::fs::remove_dir(&dir).is_ok() {
            tracing::info!(cgroup = %dir.display(), "Removed a dead agent's cgroup");
        }
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn stale_cgroups(root: &Path, live: &Live) -> Vec<PathBuf> {
    subdirectories(root)
        .into_iter()
        .filter(|(name, _)| live.is_stale_cgroup(name))
        .map(|(_, path)| path)
        .collect()
}

#[cfg(test)]
mod tests;
