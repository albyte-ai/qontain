//! Sandbox process supervision: the minimal init that runs inside the
//! sandbox, the stop-signal forwarding it shares with the outer shim, and
//! the parent's handle on the sandbox process.

use crate::child::{self, Fail, Reporter, Stage};
use anyhow::{Result, anyhow};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicI32, Ordering};

/// Signals a supervisor passes on to the process it supervises.
pub(crate) const STOP_SIGNALS: [libc::c_int; 3] = [libc::SIGTERM, libc::SIGINT, libc::SIGHUP];

static FORWARD_TO: AtomicI32 = AtomicI32::new(0);

extern "C" fn forward(signal: libc::c_int) {
    let pid = FORWARD_TO.load(Ordering::Relaxed);
    if pid > 0 {
        unsafe { libc::kill(pid, signal) };
    }
}

fn stop_signal_set() -> libc::sigset_t {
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
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    let header = Header {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    const CAP_KILL: u32 = 5;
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
    unsafe { libc::sigprocmask(libc::SIG_BLOCK, &blocked, std::ptr::null_mut()) };

    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // `spawn` execs or exits; never fall back into the supervisor.
        spawn();
        unsafe { libc::_exit(child::EXIT_SETUP_FAILED) };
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
    unsafe { libc::sigprocmask(libc::SIG_UNBLOCK, &blocked, std::ptr::null_mut()) };

    loop {
        let mut status = 0;
        let reaped = unsafe { libc::waitpid(-1, &mut status, 0) };
        if reaped == pid {
            unsafe { libc::_exit(child::exit_code(status)) };
        }
        if reaped < 0 && child::errno() != libc::EINTR {
            unsafe { libc::_exit(child::EXIT_SETUP_FAILED) };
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
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        let pidfd = (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd as i32) });
        Self {
            pid,
            pidfd,
            status: None,
        }
    }

    /// Send `signal`, unless the process has already been reaped.
    pub fn signal(&self, signal: libc::c_int) -> Result<()> {
        if self.status.is_some() {
            return Ok(());
        }
        let ret = match &self.pidfd {
            Some(fd) => unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd(),
                    signal,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                ) as libc::c_int
            },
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
            .map(|code| code.expect("blocking wait returned"))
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
mod tests {
    use super::*;
    use crate::child::Pipe;

    fn fork_sleeper() -> libc::pid_t {
        match unsafe { libc::fork() } {
            0 => unsafe {
                libc::pause();
                libc::_exit(0)
            },
            pid => pid,
        }
    }

    #[test]
    fn a_reaped_process_is_never_signalled_again() {
        let mut process = Process::new(fork_sleeper());
        process.signal(libc::SIGTERM).unwrap();
        assert_eq!(process.wait().unwrap(), 128 + libc::SIGTERM);
        // The pid may be reused from here on; signalling must be a no-op.
        assert_eq!(process.wait().unwrap(), 128 + libc::SIGTERM);
        assert_eq!(process.try_wait().unwrap(), Some(128 + libc::SIGTERM));
        process.signal(libc::SIGKILL).unwrap();
    }

    #[test]
    fn dropping_kills_and_reaps() {
        let pid = fork_sleeper();
        drop(Process::new(pid));
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1, "pid {pid} still exists");
    }

    /// Two supervisors in a chain, as in the sandbox (shim, then init),
    /// forward SIGTERM to the workload, reap orphans, and exit with the
    /// workload's status.
    #[test]
    fn supervisors_forward_stop_signals_and_exit_with_the_workload_status() {
        let ready = Pipe::new().unwrap();
        let report = Pipe::new().unwrap();
        let supervisor = unsafe { libc::fork() };
        if supervisor == 0 {
            let ready_fd = ready.write.as_raw_fd();
            let reporter = Reporter::new(&report.write);
            // Every level dies with its parent, so a failure cannot leave
            // processes holding the test harness's output pipe.
            let die_with_parent = || unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) };
            die_with_parent();
            // A user namespace of their own, where the supervisors hold the
            // capabilities they drop, as in the sandbox.
            if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
                unsafe { libc::_exit(1) };
            }
            supervise(reporter, move || {
                die_with_parent();
                unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
                supervise(reporter, move || {
                    die_with_parent();
                    workload(ready_fd)
                })
            });
        }
        fn workload(ready_fd: libc::c_int) {
            {
                reset_signals_for_exec();
                // An orphan for the supervisor to reap.
                if unsafe { libc::fork() } == 0 {
                    unsafe { libc::_exit(0) };
                }
                extern "C" fn on_term(_: libc::c_int) {
                    unsafe { libc::_exit(42) };
                }
                set_handler(libc::SIGTERM, on_term as *const () as libc::sighandler_t);
                let _ = child::write_byte(ready_fd);
                loop {
                    unsafe { libc::pause() };
                }
            }
        }
        drop(ready.write);
        drop(report.write);
        assert!(child::wait_for_byte(&ready.read, child::SETUP_TIMEOUT).unwrap());
        let mut process = Process::new(supervisor);
        process.signal(libc::SIGTERM).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let code = loop {
            if let Some(code) = process.try_wait().unwrap() {
                break code;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "SIGTERM never reached the workload"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert_eq!(code, 42);
        // The supervisors and the workload closed the report pipe without
        // reporting a failure.
        let reports = child::collect_reports(&report.read, child::SETUP_TIMEOUT).unwrap();
        assert!(reports.fatal.is_none() && reports.warnings.is_empty());
    }

    #[test]
    fn a_supervisor_that_cannot_drop_its_capabilities_stops() {
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("SKIP: as host root the drop succeeds");
            return;
        }
        let report = Pipe::new().unwrap();
        let reporter = Reporter::new(&report.write);
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            supervise(reporter, || unsafe { libc::_exit(0) });
        }
        drop(report.write);
        let mut process = Process::new(pid);
        assert_eq!(process.wait().unwrap(), child::EXIT_SETUP_FAILED);
        let reports = child::collect_reports(&report.read, child::SETUP_TIMEOUT).unwrap();
        assert_eq!(
            reports.fatal,
            Some(Fail(Stage::DropCapabilities, libc::EPERM))
        );
    }
}
