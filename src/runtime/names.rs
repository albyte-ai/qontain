//! Making sure two live agents never share a name.
//!
//! A name becomes a directory under `run/`, a veth and cgroup name, a
//! docker network and container name. Two agents with one name would share
//! all of those: starting the second removed the first's firewall and took
//! over its network.

use crate::spec::AgentName;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// In the run root: the lock every start and reconcile takes, and the
/// directory of claims (`<name>.json`).
const LOCK_FILE: &str = ".names.lock";
const CLAIMS_DIR: &str = ".names";
const CLAIM_SUFFIX: &str = ".json";

/// Exclusive `flock` on `run/.names.lock`, held while a start checks and
/// claims a name and while reconcile decides what is orphaned, across every
/// qontain process on the host. Released when dropped (or when the process
/// dies).
pub(crate) struct NamesLock {
    _file: std::fs::File,
}

impl NamesLock {
    /// Blocks until no other process holds the lock.
    pub(crate) fn acquire(run_root: &Path) -> Result<Self> {
        std::fs::create_dir_all(run_root)
            .with_context(|| format!("cannot create {}", run_root.display()))?;
        let path = run_root.join(LOCK_FILE);
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .with_context(|| format!("cannot open {}", path.display()))?;
        file.lock()
            .with_context(|| format!("cannot lock {}", path.display()))?;
        Ok(Self { _file: file })
    }
}

/// A claim on a name for an agent that is starting but not yet recorded in
/// the state file. Taken under `NamesLock`, removed once the agent is
/// registered (or its start failed). A claim whose owner died is void.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Claim {
    pub pid: u32,
    pub start_time: Option<u64>,
    pub instance_id: String,
    /// The broker attribution address the starting agent will use.
    #[serde(default)]
    pub attribution: Option<String>,
}

impl Claim {
    pub(crate) fn is_live(&self) -> bool {
        crate::runtime::process::ProcessIdentity {
            pid: self.pid,
            start_time: self.start_time,
        }
        .is_alive()
    }
}

/// A recorded claim, removed when dropped.
#[derive(Debug)]
pub(crate) struct NameReservation {
    path: PathBuf,
}

impl NameReservation {
    pub(crate) fn claims_dir(run_root: &Path) -> PathBuf {
        run_root.join(CLAIMS_DIR)
    }

    fn claim_file(run_root: &Path, name: &str) -> PathBuf {
        Self::claims_dir(run_root).join(format!("{name}{CLAIM_SUFFIX}"))
    }

    /// Record the claim. Call with `NamesLock` held, after checking the
    /// name is free.
    pub(crate) fn create(run_root: &Path, name: &AgentName, claim: &Claim) -> Result<Self> {
        let dir = Self::claims_dir(run_root);
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("cannot create {}", dir.display()))?;
        let path = Self::claim_file(run_root, name.as_str());
        std::fs::write(&path, serde_json::to_vec(claim)?)
            .with_context(|| format!("cannot write {}", path.display()))?;
        Ok(Self { path })
    }

    /// The live claim on `name`, if any.
    pub(crate) fn live_claim(run_root: &Path, name: &str) -> Option<Claim> {
        let raw = std::fs::read(Self::claim_file(run_root, name)).ok()?;
        serde_json::from_slice::<Claim>(&raw)
            .ok()
            .filter(Claim::is_live)
    }

    /// Every live claim, by name.
    pub(crate) fn live_claims(run_root: &Path) -> Vec<(String, Claim)> {
        let Ok(entries) = std::fs::read_dir(Self::claims_dir(run_root)) else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|entry| {
                let file_name = entry.file_name().into_string().ok()?;
                let name = file_name.strip_suffix(CLAIM_SUFFIX)?;
                let claim = Self::live_claim(run_root, name)?;
                Some((name.to_string(), claim))
            })
            .collect()
    }
}

impl Drop for NameReservation {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Refuse a broker attribution address already used by a live agent: the
/// broker would charge one agent's traffic to the other.
pub(crate) fn ensure_unique_attribution<'a>(
    name: &str,
    addr: &str,
    in_use: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<()> {
    for (other, other_addr) in in_use {
        anyhow::ensure!(
            other == name || other_addr != addr,
            "agent {name} would be attributed as {addr}, which agent {other} already uses; \
             rename one of them"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests;
