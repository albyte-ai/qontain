//! Running the agent: unprivileged, with stop signals forwarded to it.

use crate::config::AgentIds;
use std::io;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, ExitStatus};
use std::sync::atomic::{AtomicI32, Ordering};

/// Exit status when the agent cannot be started, as a shell reports a
/// command it cannot run.
pub const CANNOT_RUN_STATUS: i32 = 127;
/// Shells report death by signal N as this plus N.
const SIGNAL_STATUS_BASE: i32 = 128;
/// Exit status when the agent's own status cannot be read.
const UNKNOWN_STATUS: i32 = 1;
const STOP_SIGNALS: [libc::c_int; 3] = [libc::SIGTERM, libc::SIGINT, libc::SIGHUP];

/// The agent's pid once it runs, for the signal handler.
static CHILD: AtomicI32 = AtomicI32::new(0);

extern "C" fn forward(signal: libc::c_int) {
    let pid = CHILD.load(Ordering::Relaxed);
    if pid > 0 {
        // SAFETY: kill(2) is async-signal-safe and takes no pointers.
        unsafe { libc::kill(pid, signal) };
    }
}

fn stop_signal_set() -> libc::sigset_t {
    // SAFETY: sigset_t is plain old data; sigemptyset initialises it before
    // sigaddset adds to it, both through a pointer to this local.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for signal in STOP_SIGNALS {
            libc::sigaddset(&mut set, signal);
        }
        set
    }
}

/// Install the forwarding handlers with the stop signals blocked. Call
/// before starting any thread: threads inherit the mask, so once
/// [`run_agent`] unblocks them on the main thread, a stop signal can only
/// land there, after the agent's pid is known.
pub fn prepare_signal_forwarding() {
    let set = stop_signal_set();
    // SAFETY: `set` is an initialised sigset_t and a null old-mask pointer
    // is allowed; `forward` only does async-signal-safe work.
    unsafe {
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        for signal in STOP_SIGNALS {
            libc::signal(signal, forward as *const () as libc::sighandler_t);
        }
    }
}

/// Become `ids` with no supplementary groups, never to gain privileges
/// again: no_new_privs makes execve ignore setuid bits and file
/// capabilities, so a setuid program in the image cannot hand the agent
/// the guest's root back. Runs in the forked child before exec, so only
/// async-signal-safe calls.
fn drop_privileges(ids: AgentIds) -> io::Result<()> {
    let AgentIds { uid, gid } = ids;
    // SAFETY: these calls take no pointers except setgroups' null list,
    // which is valid for an empty list.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::setgroups(0, std::ptr::null()) != 0
            || libc::setresgid(gid, gid, gid) != 0
            || libc::setresuid(uid, uid, uid) != 0
        {
            return Err(io::Error::last_os_error());
        }
        if libc::getuid() != uid
            || libc::geteuid() != uid
            || libc::getgid() != gid
            || libc::getegid() != gid
        {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
    }
    Ok(())
}

/// Run the agent as `ids`, forwarding stop signals, and return its exit
/// status. std resets the child's signal mask before exec.
pub fn run_agent(command: &[String], ids: AgentIds) -> i32 {
    let mut agent = Command::new(&command[0]);
    agent.args(&command[1..]);
    // SAFETY: drop_privileges only makes async-signal-safe calls, as a
    // pre_exec hook must.
    unsafe { agent.pre_exec(move || drop_privileges(ids)) };
    let spawned = agent.spawn();
    if let Ok(child) = &spawned {
        CHILD.store(child.id() as i32, Ordering::Relaxed);
    }
    let set = stop_signal_set();
    // SAFETY: `set` is an initialised sigset_t; a null old-mask pointer is
    // allowed.
    unsafe { libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut()) };
    match spawned {
        Ok(mut child) => exit_status(child.wait()),
        Err(e) => {
            eprintln!(
                "qontain-guest: cannot run {:?} as {}:{}: {e}",
                command[0], ids.uid, ids.gid
            );
            CANNOT_RUN_STATUS
        }
    }
}

/// The agent's exit status as a shell would report it.
fn exit_status(waited: io::Result<ExitStatus>) -> i32 {
    match waited {
        Ok(status) => status
            .code()
            .or_else(|| status.signal().map(|s| SIGNAL_STATUS_BASE + s))
            .unwrap_or(UNKNOWN_STATUS),
        Err(_) => UNKNOWN_STATUS,
    }
}

#[cfg(test)]
mod tests;
