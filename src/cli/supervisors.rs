//! Stopping background supervisors: SIGTERM, a grace period, then SIGKILL.

use nix::errno::Errno;
use nix::sys::signal::{Signal, kill};
use std::time::Duration;

/// How long a SIGKILLed process gets to disappear.
const KILL_WAIT: Duration = Duration::from_secs(5);

/// How often a signalled process is checked for having exited.
const EXIT_POLL_INTERVAL: Duration = Duration::from_millis(200);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopped {
    /// It was not running.
    NotRunning,
    /// It runs as another user, so this process may not signal it.
    NotPermitted,
    /// It exited after SIGTERM, having torn down its own agents.
    Exited,
    /// It ignored SIGTERM and was SIGKILLed: its agents may still run.
    Killed,
    /// It is still alive after SIGKILL.
    Survived,
}

pub fn is_alive(pid: u32) -> bool {
    qontain::state::is_running(pid)
}

/// SIGTERM every live pid, wait up to `grace` for them all to exit, then
/// SIGKILL the rest. Returns each pid's outcome, in input order.
pub async fn stop_all(pids: &[u32], grace: Duration) -> Vec<(u32, Stopped)> {
    let mut outcomes: Vec<(u32, Stopped)> = pids.iter().map(|&pid| (pid, terminate(pid))).collect();

    let signalled = |outcomes: &[(u32, Stopped)]| -> Vec<u32> {
        outcomes
            .iter()
            .filter(|(pid, s)| *s == Stopped::Exited && is_alive(*pid))
            .map(|(pid, _)| *pid)
            .collect()
    };
    wait_for_exit(|| signalled(&outcomes).is_empty(), grace).await;

    let stragglers = signalled(&outcomes);
    for pid in &stragglers {
        if let Some(p) = qontain::state::signal_target(*pid) {
            let _ = kill(p, Signal::SIGKILL);
        }
    }
    wait_for_exit(|| stragglers.iter().all(|p| !is_alive(*p)), KILL_WAIT).await;
    for (pid, outcome) in &mut outcomes {
        if stragglers.contains(pid) {
            *outcome = if is_alive(*pid) {
                Stopped::Survived
            } else {
                Stopped::Killed
            };
        }
    }
    outcomes
}

/// Send SIGTERM; `Exited` means it was delivered.
fn terminate(pid: u32) -> Stopped {
    let Some(target) = qontain::state::signal_target(pid) else {
        return Stopped::NotRunning;
    };
    match kill(target, Signal::SIGTERM) {
        Ok(()) => Stopped::Exited,
        Err(Errno::EPERM) => Stopped::NotPermitted,
        Err(_) => Stopped::NotRunning,
    }
}

async fn wait_for_exit(mut done: impl FnMut() -> bool, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    while !done() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(EXIT_POLL_INTERVAL).await;
    }
}

#[cfg(test)]
mod tests;
