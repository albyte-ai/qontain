//! Telling whether a recorded agent process is still that agent, and
//! signalling it only if it is.
//!
//! `kill(pid, 0)` alone is wrong twice over: it succeeds for a zombie (an
//! exited agent nobody has reaped yet), and for whatever unrelated process
//! later reuses the pid. A pid is therefore recorded with its start time,
//! and is the agent only while it is not a zombie and still has that start
//! time.

use anyhow::Result;
use nix::sys::signal::Signal;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: u32,
    /// Clock ticks since boot (/proc/<pid>/stat field 22). None when not
    /// recorded (old state files) or not available (macOS).
    pub start_time: Option<u64>,
}

/// What `/proc/<pid>/stat` says about a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcStat {
    pub state: char,
    pub start_time: u64,
}

/// Parse `/proc/<pid>/stat`. The command name (field 2) may contain spaces
/// and parentheses, so fields are counted from its closing parenthesis.
pub fn parse_stat(stat: &str) -> Option<ProcStat> {
    let rest = stat.get(stat.rfind(')')? + 1..)?;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    // `rest` starts at field 3 (state); start time is field 22.
    let start_time = fields.nth(22 - 4)?.parse().ok()?;
    Some(ProcStat { state, start_time })
}

#[cfg(target_os = "linux")]
pub fn proc_stat(pid: u32) -> Option<ProcStat> {
    parse_stat(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

#[cfg(not(target_os = "linux"))]
pub fn proc_stat(_pid: u32) -> Option<ProcStat> {
    None
}

impl ProcessIdentity {
    /// Record `pid` as it is now.
    pub fn capture(pid: u32) -> Self {
        Self {
            pid,
            start_time: proc_stat(pid).map(|s| s.start_time),
        }
    }

    pub fn from_state(agent: &crate::state::AgentState) -> Self {
        Self {
            pid: agent.pid,
            start_time: agent.pid_start_time,
        }
    }

    /// Whether this exact process is alive: it exists, is not a zombie,
    /// and, when a start time was recorded, still has it.
    pub fn is_alive(&self) -> bool {
        let Some(pid) = crate::state::signal_target(self.pid) else {
            return false;
        };
        if let Some(stat) = proc_stat(self.pid) {
            return !matches!(stat.state, 'Z' | 'X')
                && self.start_time.is_none_or(|t| t == stat.start_time);
        }
        if cfg!(target_os = "linux") {
            return false;
        }
        match nix::sys::signal::kill(pid, None) {
            Ok(()) => true,
            Err(e) => e == nix::errno::Errno::EPERM,
        }
    }

    /// Signal the process if it is still this agent. Returns whether a
    /// signal was sent.
    pub fn signal(&self, signal: Signal) -> bool {
        match crate::state::signal_target(self.pid) {
            Some(pid) if self.is_alive() => nix::sys::signal::kill(pid, signal).is_ok(),
            _ => false,
        }
    }
}

/// cgroup v2 operations on an agent's cgroup.
pub mod cgroup {
    use super::*;

    /// Where qontain's sandboxes create their cgroups.
    pub const QONTAIN_CGROUP_ROOT: &str = "/sys/fs/cgroup/qontain";

    /// The cgroup a state record names, if it is one of qontain's: a path
    /// read back from the state file must not make the runtime write to an
    /// arbitrary file.
    pub fn validate(path: &str, root: &Path) -> Option<PathBuf> {
        let path = Path::new(path);
        let inside = path.strip_prefix(root).ok()?;
        let mut parts = inside.components();
        let single =
            matches!(parts.next(), Some(std::path::Component::Normal(_))) && parts.next().is_none();
        single.then(|| path.to_path_buf())
    }

    /// Freeze (`true`) or thaw every process in the cgroup.
    pub fn freeze(cgroup: &Path, frozen: bool) -> Result<()> {
        let file = cgroup.join("cgroup.freeze");
        std::fs::write(&file, if frozen { "1" } else { "0" })
            .map_err(|e| anyhow::anyhow!("cannot write {}: {e}", file.display()))
    }

    /// SIGKILL every process in the cgroup: through `cgroup.kill` (Linux
    /// 5.14+), else by signalling each member listed in `cgroup.procs`.
    /// Returns how it was done, or None if the cgroup is gone.
    pub fn kill(cgroup: &Path) -> Option<KillMethod> {
        if std::fs::write(cgroup.join("cgroup.kill"), "1").is_ok() {
            return Some(KillMethod::CgroupKill);
        }
        let procs = std::fs::read_to_string(cgroup.join("cgroup.procs")).ok()?;
        for pid in procs.lines().filter_map(|l| l.trim().parse::<u32>().ok()) {
            if let Some(pid) = crate::state::signal_target(pid) {
                let _ = nix::sys::signal::kill(pid, Signal::SIGKILL);
            }
        }
        Some(KillMethod::EachMember)
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum KillMethod {
        CgroupKill,
        EachMember,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAT: &str =
        "1234 (my (odd) cmd) S 1 1234 1234 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000 10";

    #[test]
    fn stat_fields_are_counted_from_the_last_parenthesis() {
        assert_eq!(
            parse_stat(STAT),
            Some(ProcStat {
                state: 'S',
                start_time: 987654
            })
        );
        assert_eq!(parse_stat("garbage"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_zombie_is_not_alive() {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let identity = ProcessIdentity::capture(child.id());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while proc_stat(child.id()).is_some_and(|s| s.state != 'Z') {
            assert!(std::time::Instant::now() < deadline, "child never exited");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        // Exited but unreaped: kill(pid, 0) still succeeds.
        assert!(
            nix::sys::signal::kill(nix::unistd::Pid::from_raw(child.id() as i32), None).is_ok()
        );
        assert!(!identity.is_alive());
        assert!(!identity.signal(Signal::SIGTERM));
        child.wait().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_reused_pid_is_not_the_agent() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let identity = ProcessIdentity::capture(child.id());
        assert!(identity.is_alive());
        let impostor = ProcessIdentity {
            start_time: identity.start_time.map(|t| t + 1),
            ..identity
        };
        assert!(!impostor.is_alive());
        assert!(
            !impostor.signal(Signal::SIGKILL),
            "signalled a recycled pid"
        );
        assert!(
            child.try_wait().unwrap().is_none(),
            "impostor check killed it"
        );
        assert!(identity.signal(Signal::SIGKILL));
        child.wait().unwrap();
    }

    #[test]
    fn pid_zero_and_group_pids_are_never_alive() {
        for pid in [0, u32::MAX, u32::MAX - 1] {
            assert!(
                !ProcessIdentity {
                    pid,
                    start_time: None
                }
                .is_alive()
            );
        }
    }

    #[test]
    fn only_qontain_cgroups_are_accepted_from_state() {
        let root = Path::new(cgroup::QONTAIN_CGROUP_ROOT);
        assert!(cgroup::validate("/sys/fs/cgroup/qontain/worker", root).is_some());
        for bad in [
            "/sys/fs/cgroup/qontain",
            "/sys/fs/cgroup/qontain/../system.slice",
            "/sys/fs/cgroup/qontain/a/b",
            "/etc/passwd",
            "relative",
        ] {
            assert!(cgroup::validate(bad, root).is_none(), "{bad}");
        }
    }

    #[test]
    fn freeze_writes_cgroup_freeze() {
        let dir = tempfile::tempdir().unwrap();
        cgroup::freeze(dir.path(), true).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("cgroup.freeze")).unwrap(),
            "1"
        );
        cgroup::freeze(dir.path(), false).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("cgroup.freeze")).unwrap(),
            "0"
        );
    }

    #[test]
    fn kill_prefers_cgroup_kill() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            cgroup::kill(dir.path()),
            Some(cgroup::KillMethod::CgroupKill)
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("cgroup.kill")).unwrap(),
            "1"
        );
        assert_eq!(cgroup::kill(&dir.path().join("gone")), None);
    }
}
