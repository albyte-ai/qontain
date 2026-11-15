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

/// `/proc/<pid>/stat` fields, numbered from 1 as in proc(5). Parsing starts
/// at the state, the first field after the command name.
const STAT_STATE_FIELD: usize = 3;
const STAT_START_TIME_FIELD: usize = 22;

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

impl ProcStat {
    /// Exited: a zombie (`Z`) or dead (`X`).
    pub fn has_exited(&self) -> bool {
        matches!(self.state, 'Z' | 'X')
    }
}

/// Parse `/proc/<pid>/stat`. The command name (field 2) may contain spaces
/// and parentheses, so fields are counted from its closing parenthesis.
pub fn parse_stat(stat: &str) -> Option<ProcStat> {
    let after_name = stat.get(stat.rfind(')')? + 1..)?;
    let mut fields = after_name.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let start_time = fields
        .nth(STAT_START_TIME_FIELD - STAT_STATE_FIELD - 1)?
        .parse()
        .ok()?;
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
        self.is_alive_at(pid)
    }

    #[cfg(target_os = "linux")]
    fn is_alive_at(&self, _pid: nix::unistd::Pid) -> bool {
        proc_stat(self.pid).is_some_and(|stat| {
            !stat.has_exited() && self.start_time.is_none_or(|t| t == stat.start_time)
        })
    }

    /// Without /proc there is no start time to compare: any process with
    /// the pid counts, and EPERM means one exists.
    #[cfg(not(target_os = "linux"))]
    fn is_alive_at(&self, pid: nix::unistd::Pid) -> bool {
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

    pub(crate) const FREEZE_FILE: &str = "cgroup.freeze";
    /// Linux 5.14 and later.
    pub(crate) const KILL_FILE: &str = "cgroup.kill";
    pub(crate) const PROCS_FILE: &str = "cgroup.procs";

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
        let file = cgroup.join(FREEZE_FILE);
        std::fs::write(&file, if frozen { "1" } else { "0" })
            .map_err(|e| anyhow::anyhow!("cannot write {}: {e}", file.display()))
    }

    /// SIGKILL every process in the cgroup: through `cgroup.kill`, else by
    /// signalling each member listed in `cgroup.procs`. Returns how it was
    /// done, or None if the cgroup is gone.
    pub fn kill(cgroup: &Path) -> Option<KillMethod> {
        if std::fs::write(cgroup.join(KILL_FILE), "1").is_ok() {
            return Some(KillMethod::CgroupKill);
        }
        let procs = std::fs::read_to_string(cgroup.join(PROCS_FILE)).ok()?;
        let members = procs
            .lines()
            .filter_map(|line| line.trim().parse::<u32>().ok())
            .filter_map(crate::state::signal_target);
        for pid in members {
            let _ = nix::sys::signal::kill(pid, Signal::SIGKILL);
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
mod tests;
