//! Sweeping up what crashed or SIGKILLed runs left on the host: state
//! records of dead agents, their run directories, veths, cgroups and host
//! firewall rules.
//!
//! Runs under `NamesLock`, so no agent can be between "claimed" and
//! "registered" unseen, and only ever removes what belongs to no live agent
//! or live claim: a dead agent's name may already belong to a new one.
//!
//! Docker networks are not swept yet: qontain-docker has no way to list
//! the networks qontain created (by label).

use crate::runtime::names::NameReservation;
use crate::state::AgentState;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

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
}

/// Run directories under `run_root` that no live agent owns.
pub(crate) fn stale_run_dirs(run_root: &Path, live: &Live) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(run_root) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            (!name.starts_with('.') && !live.names.contains(&name)).then(|| e.path())
        })
        .collect()
}

/// Remove host leftovers of `dead` agents and anything else no live agent
/// owns. Blocking; best effort.
pub(crate) fn sweep(run_root: &Path, live: &Live, dead: &[AgentState]) {
    for dir in stale_run_dirs(run_root, live) {
        tracing::info!(dir = %dir.display(), "Removing a dead agent's run directory");
        crate::runtime::rootfs::remove_run_dir(&dir);
    }
    #[cfg(native_sandbox)]
    for agent in dead {
        if (agent.isolation == "native" || agent.isolation == "microvm")
            && !live.names.contains(&agent.name)
        {
            let _ = qontain_native::cleanup_orphaned_veth(&agent.name);
        }
    }
    #[cfg(not(native_sandbox))]
    let _ = dead;
    #[cfg(target_os = "linux")]
    if nix::unistd::geteuid().is_root() {
        sweep_cgroups(
            Path::new(crate::runtime::process::cgroup::QONTAIN_CGROUP_ROOT),
            live,
        );
        #[cfg(feature = "docker")]
        crate::runtime::backend::docker::host_firewall::remove_stale(|tag| {
            live.instances.contains(tag)
        });
    }
}

/// Empty agent cgroups (`<name>` and the VMM's `vm-<name>`) of agents that
/// are not live. `rmdir` refuses a cgroup that still has processes.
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
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let agent = name.strip_prefix("vm-").unwrap_or(&name);
            (!live.names.contains(agent) && !live.names.contains(&name)).then(|| e.path())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(name: &str, instance: &str) -> AgentState {
        AgentState {
            id: format!("{name}-id"),
            name: name.into(),
            instance_id: Some(instance.into()),
            ..Default::default()
        }
    }

    #[test]
    fn live_agents_and_claims_are_live() {
        let run = tempfile::tempdir().unwrap();
        let me = crate::runtime::process::ProcessIdentity::capture(std::process::id());
        let _claim = NameReservation::create(
            run.path(),
            &crate::runtime::AgentName::parse("starting").unwrap(),
            &crate::runtime::names::Claim {
                pid: me.pid,
                start_time: me.start_time,
                instance_id: "i-starting".into(),
                attribution: None,
            },
        )
        .unwrap();
        let live = Live::collect(&[agent("running", "i-running")], run.path());
        assert!(live.names.contains("running") && live.names.contains("starting"));
        assert!(live.instances.contains("i-running") && live.instances.contains("i-starting"));
    }

    #[test]
    fn only_run_dirs_of_agents_that_are_gone_are_swept() {
        let run = tempfile::tempdir().unwrap();
        for dir in ["live", "dead", ".names"] {
            std::fs::create_dir_all(run.path().join(dir)).unwrap();
        }
        std::fs::write(run.path().join(".names.lock"), "").unwrap();
        let live = Live::collect(&[agent("live", "i")], run.path());
        assert_eq!(stale_run_dirs(run.path(), &live), [run.path().join("dead")]);

        sweep(run.path(), &live, &[]);
        assert!(run.path().join("live").exists());
        assert!(!run.path().join("dead").exists());
        assert!(run.path().join(".names").exists());
    }

    #[test]
    fn cgroups_of_live_agents_and_their_vmms_are_kept() {
        let root = tempfile::tempdir().unwrap();
        for dir in ["live", "vm-live", "dead", "vm-dead"] {
            std::fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        let live = Live::collect(&[agent("live", "i")], root.path());
        let mut stale = stale_cgroups(root.path(), &live);
        stale.sort();
        assert_eq!(
            stale,
            [root.path().join("dead"), root.path().join("vm-dead")]
        );
        sweep_cgroups(root.path(), &live);
        assert!(root.path().join("vm-live").exists());
        assert!(!root.path().join("vm-dead").exists());
    }
}
