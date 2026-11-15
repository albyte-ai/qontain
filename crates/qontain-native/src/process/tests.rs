use super::*;
use crate::child::Pipe;
use rstest::rstest;
use std::time::{Duration, Instant};

/// A pid no process has: above the kernel's pid_max.
const NO_SUCH_PID: libc::pid_t = libc::pid_t::MAX;
/// A signal number no kernel defines.
const NO_SUCH_SIGNAL: libc::c_int = 999;

fn fork_sleeper() -> libc::pid_t {
    // SAFETY: the child only waits for a signal.
    match unsafe { libc::fork() } {
        0 => loop {
            // SAFETY: pause takes no arguments.
            unsafe { libc::pause() };
        },
        pid => pid,
    }
}

/// A handle on a sleeper, signalled through a pidfd or by pid.
fn sleeper(with_pidfd: bool) -> Process {
    let mut process = Process::new(fork_sleeper());
    if !with_pidfd {
        process.pidfd = None;
    }
    process
}

fn is_root() -> bool {
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

#[rstest]
fn a_reaped_process_is_never_signalled_again(#[values(true, false)] with_pidfd: bool) {
    let mut process = sleeper(with_pidfd);
    assert_eq!(process.try_wait().unwrap(), None, "the sleeper exited");
    process.signal(libc::SIGTERM).unwrap();
    assert_eq!(process.wait().unwrap(), 128 + libc::SIGTERM);
    // The pid may be reused from here on; signalling must be a no-op.
    assert_eq!(process.wait().unwrap(), 128 + libc::SIGTERM);
    assert_eq!(process.try_wait().unwrap(), Some(128 + libc::SIGTERM));
    process.signal(libc::SIGKILL).unwrap();
}

#[rstest]
fn a_signal_the_kernel_refuses_is_an_error(#[values(true, false)] with_pidfd: bool) {
    let process = sleeper(with_pidfd);
    let error = process.signal(NO_SUCH_SIGNAL).unwrap_err().to_string();
    assert!(error.contains("Failed to signal sandbox PID"), "{error}");
}

#[test]
fn a_process_that_is_gone_needs_no_signal() {
    let process = Process {
        pid: NO_SUCH_PID,
        pidfd: None,
        status: None,
    };
    process.signal(libc::SIGTERM).unwrap();
}

#[test]
fn a_process_that_is_not_our_child_cannot_be_waited_for() {
    let mut process = Process::new(NO_SUCH_PID);
    let error = process.try_wait().unwrap_err().to_string();
    assert!(
        error.contains(&format!("Failed to wait for sandbox PID {NO_SUCH_PID}")),
        "{error}"
    );
}

#[test]
fn dropping_kills_and_reaps() {
    let pid = fork_sleeper();
    let process = Process::new(pid);
    assert_eq!(process.pid(), pid);
    drop(process);
    // SAFETY: signal 0 only checks whether the pid exists.
    assert_eq!(unsafe { libc::kill(pid, 0) }, -1, "pid {pid} still exists");
}

#[test]
fn signals_are_back_to_their_defaults_for_the_program_exec_runs() {
    let pipe = Pipe::new().unwrap();
    let write = pipe.write.as_raw_fd();
    // SAFETY: the child makes only async-signal-safe calls and exits.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        set_handler(libc::SIGTERM, libc::SIG_IGN);
        let blocked = stop_signal_set();
        // SAFETY: sigprocmask reads `blocked` only.
        unsafe { libc::sigprocmask(libc::SIG_BLOCK, &blocked, std::ptr::null_mut()) };
        reset_signals_for_exec();
        let _ = child::write_byte(write);
        loop {
            // SAFETY: pause takes no arguments.
            unsafe { libc::pause() };
        }
    }
    drop(pipe.write);
    assert!(child::wait_for_byte(&pipe.read, child::SETUP_TIMEOUT).unwrap());
    let mut process = Process::new(pid);
    process.signal(libc::SIGTERM).unwrap();
    // Neither ignored nor blocked any more: SIGTERM ends it.
    assert_eq!(process.wait().unwrap(), 128 + libc::SIGTERM);
}

/// Two supervisors in a chain, as in the sandbox (shim, then init),
/// forward SIGTERM to the workload, reap orphans, and exit with the
/// workload's status. They run in a user namespace of their own, where
/// they hold the capabilities they drop, as in the sandbox.
#[test]
fn supervisors_forward_stop_signals_and_exit_with_the_workload_status() {
    let ready = Pipe::new().unwrap();
    let report = Pipe::new().unwrap();
    let ready_fd = ready.write.as_raw_fd();
    let reporter = Reporter::new(&report.write);
    // SAFETY: the child makes only async-signal-safe calls and exits.
    let supervisor = unsafe { libc::fork() };
    if supervisor == 0 {
        // Every level dies with its parent, so a failure cannot leave
        // processes holding the test harness's output pipe.
        // SAFETY: prctl and unshare take integers.
        let die_with_parent = || unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) };
        die_with_parent();
        // SAFETY: as above; a forked child is single-threaded, as
        // unsharing a user namespace requires.
        if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
            child::exit_now(1);
        }
        supervise(reporter, move || {
            die_with_parent();
            // SAFETY: as above.
            unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
            supervise(reporter, move || {
                die_with_parent();
                workload(ready_fd)
            })
        });
    }
    fn workload(ready_fd: libc::c_int) {
        reset_signals_for_exec();
        // An orphan for the supervisor to reap.
        // SAFETY: the grandchild exits at once.
        if unsafe { libc::fork() } == 0 {
            child::exit_now(0);
        }
        extern "C" fn on_term(_: libc::c_int) {
            child::exit_now(42);
        }
        set_handler(libc::SIGTERM, on_term as *const () as libc::sighandler_t);
        let _ = child::write_byte(ready_fd);
        loop {
            // SAFETY: pause takes no arguments.
            unsafe { libc::pause() };
        }
    }
    drop(ready.write);
    drop(report.write);
    assert!(child::wait_for_byte(&ready.read, child::SETUP_TIMEOUT).unwrap());
    let mut process = Process::new(supervisor);
    process.signal(libc::SIGTERM).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let code = loop {
        if let Some(code) = process.try_wait().unwrap() {
            break code;
        }
        assert!(
            Instant::now() < deadline,
            "SIGTERM never reached the workload"
        );
        std::thread::yield_now();
    };
    assert_eq!(code, 42);
    // The supervisors and the workload all closed the report pipe without
    // reporting a failure.
    let reports = child::collect_reports(&report.read, child::SETUP_TIMEOUT).unwrap();
    assert!(reports.fatal.is_none() && reports.warnings.is_empty());
}

#[test]
fn a_supervisor_that_cannot_drop_its_capabilities_stops() {
    if is_root() {
        eprintln!("SKIP: as host root the drop succeeds");
        return;
    }
    let report = Pipe::new().unwrap();
    let reporter = Reporter::new(&report.write);
    // SAFETY: the child makes only async-signal-safe calls and exits.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        supervise(reporter, || child::exit_now(0));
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
