//! Sandbox process supervision: the minimal init that runs inside the
//! sandbox, the stop-signal forwarding it shares with the outer shim, and
//! the parent's handle on the sandbox process.

use crate::child::{self, Fail, Reporter, Stage};
use anyhow::{Result, anyhow};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicI32, Ordering};

/// Signals a supervisor passes on to the process it supervises.
pub(crate) const STOP_SIGNALS: [libc::c_int; 3] = [libc::SIGTERM, libc::SIGINT, libc::SIGHUP];
/// The capability set layout capset takes two 32-bit words of.
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
const CAP_KILL: u32 = 5;
/// waitpid's "any child".
const ANY_CHILD: libc::pid_t = -1;

/// The process a supervisor forwards stop signals to; 0 until it exists.
static FORWARD_TO: AtomicI32 = AtomicI32::new(0);

extern "C" fn forward(signal: libc::c_int) {
    let pid = FORWARD_TO.load(Ordering::Relaxed);
    if pid > 0 {
        // SAFETY: kill is async-signal-safe and takes integers.
        unsafe { libc::kill(pid, signal) };
    }
}

fn stop_signal_set() -> libc::sigset_t {
    // SAFETY: an all-zero sigset_t is a valid value to initialise, and the
    // set calls write only into `set`.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for signal in STOP_SIGNALS {
            libc::sigaddset(&mut set, signal);
        }
        set
    }
}

fn set_handler(signal: libc::c_int, handler: libc::sighandler_t) {
    // SAFETY: `action` is fully initialised before sigaction reads it, and
    // `handler` is SIG_DFL or an extern "C" fn(c_int) that only makes
    // async-signal-safe calls.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handler;
        action.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut action.sa_mask);
        libc::sigaction(signal, &action, std::ptr::null_mut());
    }
}

/// Restore default dispositions and an empty signal mask, as a freshly
/// exec'd program expects. SIGPIPE matters: the Rust runtime that forked us
/// ignores it, and ignored signals survive execve.
pub(crate) fn reset_signals_for_exec() {
    for signal in STOP_SIGNALS.into_iter().chain([libc::SIGPIPE]) {
        set_handler(signal, libc::SIG_DFL);
    }
    // SAFETY: as in stop_signal_set; sigprocmask reads `empty` only.
    unsafe {
        let mut empty: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut empty);
        libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
    }
}

/// Drop every capability of the calling supervisor except CAP_KILL
/// (async-signal-safe). Lowering capabilities is not a credential change
/// that clears PR_SET_PDEATHSIG, unlike setuid.
///
/// CAP_KILL stays because a supervisor runs as container root while the
/// workload it forwards stop signals to has switched to its own uid: without
/// the capability kill() fails with EPERM and the workload never hears of a
/// stop. The supervisors live in the sandbox's user namespace, so the
/// capability reaches only processes of this sandbox.
pub(crate) fn drop_capabilities_but_kill() -> Result<(), i32> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: libc::c_int,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let header = Header {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let kill = 1u32 << CAP_KILL;
    let data = [
        Data {
            effective: kill,
            permitted: kill,
            inheritable: 0,
        },
        Data {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
    ];
    // SAFETY: PR_CAP_AMBIENT takes integers; capset reads one version 3
    // header and the two data words that version defines.
    unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        );
        if libc::syscall(libc::SYS_capset, &header as *const Header, data.as_ptr()) != 0 {
            return Err(child::errno());
        }
    }
    Ok(())
}

/// Fork `spawn` as the supervised process, then supervise it: forward stop
/// signals to it, reap every child that exits (orphans included, when this
/// is PID 1 of a namespace or a subreaper), and exit with its status.
///
/// Used for the sandbox's init and for the shim outside the PID namespace.
/// The supervisor keeps only CAP_KILL, and gives up its copy of the
/// report pipe so the parent sees end-of-file once the workload has exec'd.
pub(crate) fn supervise(reporter: Reporter, spawn: impl FnOnce()) -> ! {
    // Block stop signals across fork so none arrives before the handler
    // knows whom to forward it to. The child inherits the block (a nested
    // supervisor or the payload undoes it), so it is lifted explicitly
    // below rather than by restoring whatever mask this process inherited.
    let blocked = stop_signal_set();
    // SAFETY: sigprocmask reads `blocked` only.
    unsafe { libc::sigprocmask(libc::SIG_BLOCK, &blocked, std::ptr::null_mut()) };

    // SAFETY: the child runs `spawn`, which execs or exits through
    // exit_now, never returning into the supervisor.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        spawn();
        child::exit_now(child::EXIT_SETUP_FAILED);
    }
    if pid < 0 {
        reporter.fail(Fail::last(Stage::Fork));
    }
    // A supervisor left with every capability of the namespace is not
    // confined as designed: stop rather than run on.
    if let Err(errno) = drop_capabilities_but_kill() {
        reporter.fail(Fail(Stage::DropCapabilities, errno));
    }
    reporter.close();

    FORWARD_TO.store(pid, Ordering::Relaxed);
    for signal in STOP_SIGNALS {
        set_handler(signal, forward as *const () as libc::sighandler_t);
    }
    // SAFETY: as above.
    unsafe { libc::sigprocmask(libc::SIG_UNBLOCK, &blocked, std::ptr::null_mut()) };

    loop {
        let mut status = 0;
        // SAFETY: `status` is a valid place for waitpid to write.
        let reaped = unsafe { libc::waitpid(ANY_CHILD, &mut status, 0) };
        if reaped == pid {
            child::exit_now(child::exit_code(status));
        }
        if reaped < 0 && child::errno() != libc::EINTR {
            child::exit_now(child::EXIT_SETUP_FAILED);
        }
    }
}

/// The parent's handle on a forked sandbox process. Signals go through a
/// pidfd where the kernel has them (5.3+), and never once the process has
/// been reaped, so a recycled pid is never signalled.
pub(crate) struct Process {
    pid: libc::pid_t,
    pidfd: Option<OwnedFd>,
    status: Option<i32>,
}

impl Process {
    /// Take ownership of an unreaped child.
    pub fn new(pid: libc::pid_t) -> Self {
        // SAFETY: pidfd_open takes integers and returns a new descriptor.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        // SAFETY: a non-negative result is a descriptor nothing else owns.
        let pidfd = (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd as i32) });
        Self {
            pid,
            pidfd,
            status: None,
        }
    }

    /// The process's pid.
    pub fn pid(&self) -> libc::pid_t {
        self.pid
    }

    /// Send `signal`, unless the process has already been reaped.
    pub fn signal(&self, signal: libc::c_int) -> Result<()> {
        if self.status.is_some() {
            return Ok(());
        }
        let ret = match &self.pidfd {
            // SAFETY: the pidfd is open for as long as `self`; no siginfo.
            Some(fd) => unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd(),
                    signal,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                ) as libc::c_int
            },
            // SAFETY: the pid is our unreaped child, so not yet recycled.
            None => unsafe { libc::kill(self.pid, signal) },
        };
        if ret != 0 {
            let err = std::io::Error::last_os_error();
            // Exited but not yet reaped: nothing left to signal.
            if err.raw_os_error() == Some(libc::ESRCH) {
                return Ok(());
            }
            return Err(anyhow!("Failed to signal sandbox PID {}: {err}", self.pid));
        }
        Ok(())
    }

    /// Wait for exit and return the status, shell style. Idempotent.
    pub fn wait(&mut self) -> Result<i32> {
        self.reap(0)
            .map(|code| code.expect("a blocking waitpid returns only once the process exited"))
    }

    /// Reap the process if it has exited.
    pub fn try_wait(&mut self) -> Result<Option<i32>> {
        self.reap(libc::WNOHANG)
    }

    fn reap(&mut self, flags: libc::c_int) -> Result<Option<i32>> {
        if let Some(code) = self.status {
            return Ok(Some(code));
        }
        loop {
            let mut status = 0;
            // SAFETY: `status` is a valid place for waitpid to write.
            let ret = unsafe { libc::waitpid(self.pid, &mut status, flags) };
            if ret == 0 {
                return Ok(None);
            }
            if ret < 0 {
                if child::errno() == libc::EINTR {
                    continue;
                }
                return Err(anyhow!(
                    "Failed to wait for sandbox PID {}: {}",
                    self.pid,
                    std::io::Error::last_os_error()
                ));
            }
            let code = child::exit_code(status);
            self.status = Some(code);
            return Ok(Some(code));
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if self.status.is_none() {
            let _ = self.signal(libc::SIGKILL);
            let _ = self.wait();
        }
    }
}

#[cfg(test)]
mod tests;
