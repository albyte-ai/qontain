//! Agent names: what a name may contain, and making sure two live agents
//! never share one.
//!
//! A name becomes a directory under `run/`, a veth and cgroup name, a
//! docker network and container name, so it must be a plain identifier.
//! Two agents with one name would share all of those: starting the second
//! removed the first's firewall and took over its network.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// A validated agent name: `[a-z0-9][a-z0-9_-]{0,62}`.
///
/// The spec is getting its own `AgentName` type, validated at parse time;
/// once it lands this one should be replaced by it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AgentName(String);

impl AgentName {
    pub fn parse(name: &str) -> Result<Self> {
        let mut chars = name.chars();
        let first_ok = chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
        let rest_ok =
            chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
        anyhow::ensure!(
            first_ok && rest_ok && name.len() <= 63,
            "invalid agent name {name:?}: use 1-63 lowercase letters, digits, '-' or '_', \
             starting with a letter or digit"
        );
        Ok(Self(name.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for AgentName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Exclusive `flock` on `run/.names.lock`, held while a start checks and
/// claims a name and while reconcile decides what is orphaned, across every
/// qontain process on the host. Released when dropped (or when the process
/// dies).
pub(crate) struct NamesLock {
    _file: std::fs::File,
}

impl NamesLock {
    pub(crate) fn acquire(run_root: &Path) -> Result<Self> {
        use std::os::fd::AsRawFd;
        std::fs::create_dir_all(run_root)
            .with_context(|| format!("cannot create {}", run_root.display()))?;
        let path = run_root.join(".names.lock");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .with_context(|| format!("cannot open {}", path.display()))?;
        loop {
            if unsafe { nix::libc::flock(file.as_raw_fd(), nix::libc::LOCK_EX) } == 0 {
                return Ok(Self { _file: file });
            }
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                return Err(err).with_context(|| format!("cannot lock {}", path.display()));
            }
        }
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

#[derive(Debug)]
pub(crate) struct NameReservation {
    path: PathBuf,
}

impl NameReservation {
    pub(crate) fn claims_dir(run_root: &Path) -> PathBuf {
        run_root.join(".names")
    }

    /// Record the claim. Call with `NamesLock` held, after checking the
    /// name is free.
    pub(crate) fn create(run_root: &Path, name: &AgentName, claim: &Claim) -> Result<Self> {
        let dir = Self::claims_dir(run_root);
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(format!("{name}.json"));
        std::fs::write(&path, serde_json::to_vec(claim)?)
            .with_context(|| format!("cannot write {}", path.display()))?;
        Ok(Self { path })
    }

    /// The live claim on `name`, if any.
    pub(crate) fn live_claim(run_root: &Path, name: &str) -> Option<Claim> {
        let raw = std::fs::read(Self::claims_dir(run_root).join(format!("{name}.json"))).ok()?;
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
            .filter_map(|e| {
                let name = e.file_name().to_str()?.strip_suffix(".json")?.to_string();
                Some((name.clone(), Self::live_claim(run_root, &name)?))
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
mod tests {
    use super::*;

    #[test]
    fn plain_identifiers_are_valid_names() {
        for good in ["a", "worker", "worker-2", "w_1", "0agent", &"a".repeat(63)] {
            assert!(AgentName::parse(good).is_ok(), "{good}");
        }
    }

    #[test]
    fn names_that_escape_or_confuse_paths_and_tools_are_rejected() {
        for bad in [
            "",
            "-rf",
            "_x",
            "../etc",
            "..",
            "a/b",
            "/abs",
            "Worker",
            "a b",
            "a.b",
            "a:b",
            "naïve",
            &"a".repeat(64),
        ] {
            let err = AgentName::parse(bad).unwrap_err().to_string();
            assert!(err.contains("invalid agent name"), "{bad}: {err}");
        }
    }

    #[test]
    fn a_claim_lasts_while_its_owner_lives() {
        let dir = tempfile::tempdir().unwrap();
        let name = AgentName::parse("worker").unwrap();
        let me = crate::runtime::process::ProcessIdentity::capture(std::process::id());
        let claim = Claim {
            pid: me.pid,
            start_time: me.start_time,
            instance_id: "i".into(),
            attribution: None,
        };
        let reservation = NameReservation::create(dir.path(), &name, &claim).unwrap();
        assert!(NameReservation::live_claim(dir.path(), "worker").is_some());
        assert_eq!(NameReservation::live_claims(dir.path()).len(), 1);
        drop(reservation);
        assert!(NameReservation::live_claim(dir.path(), "worker").is_none());

        let dead = Claim {
            pid: u32::MAX - 1,
            ..claim
        };
        let _stale = NameReservation::create(dir.path(), &name, &dead).unwrap();
        assert!(NameReservation::live_claim(dir.path(), "worker").is_none());
    }

    #[test]
    fn the_lock_is_exclusive_across_open_files() {
        let dir = tempfile::tempdir().unwrap();
        let held = NamesLock::acquire(dir.path()).unwrap();
        let path = dir.path().to_path_buf();
        let (tx, rx) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            let _second = NamesLock::acquire(&path).unwrap();
            tx.send(()).unwrap();
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(200))
                .is_err()
        );
        drop(held);
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        waiter.join().unwrap();
    }

    #[test]
    fn attribution_collisions_with_other_agents_are_refused() {
        let live = [("a", "0.77.1.2"), ("b", "0.77.3.4")];
        assert!(ensure_unique_attribution("c", "0.77.9.9", live).is_ok());
        assert!(ensure_unique_attribution("a", "0.77.1.2", live).is_ok());
        let err = ensure_unique_attribution("c", "0.77.3.4", live).unwrap_err();
        assert!(err.to_string().contains("agent b already uses"), "{err}");
    }
}
