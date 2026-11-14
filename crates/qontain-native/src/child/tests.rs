use super::*;
use rstest::rstest;
use std::ffi::CStr;

/// Fork, run `child` (async-signal-safe calls only) and return its exit
/// status.
fn in_child(child: impl FnOnce() -> i32) -> i32 {
    // SAFETY: the child only runs `child`, which makes async-signal-safe
    // calls, and then exits.
    match unsafe { libc::fork() } {
        0 => exit_now(child()),
        pid if pid > 0 => {
            let mut status = 0;
            // SAFETY: waits for the child just forked.
            unsafe { libc::waitpid(pid, &mut status, 0) };
            exit_code(status)
        }
        _ => panic!("fork failed: {}", std::io::Error::last_os_error()),
    }
}

fn is_open(fd: RawFd) -> bool {
    // SAFETY: F_GETFD only reads the descriptor's flags.
    unsafe { libc::fcntl(fd, libc::F_GETFD) >= 0 }
}

#[rstest]
#[case(0, "/proc/self/fd/0")]
#[case(7, "/proc/self/fd/7")]
#[case(1234, "/proc/self/fd/1234")]
#[case(i32::MAX, "/proc/self/fd/2147483647")]
#[case::negative(-1, "/proc/self/fd/0")]
fn fd_paths_are_nul_terminated_decimal(#[case] fd: RawFd, #[case] expected: &str) {
    let path = FdPath::new(fd);
    // SAFETY: FdPath is always NUL-terminated within its buffer.
    let text = unsafe { CStr::from_ptr(path.as_ptr()) };
    assert_eq!(text.to_str().unwrap(), expected);
}

#[rstest]
#[case::exited(0, 0)]
#[case::exited_with_a_status(3 << 8, 3)]
#[case::killed(libc::SIGKILL, 128 + libc::SIGKILL)]
#[case::stopped((libc::SIGSTOP << 8) | 0x7f, 1)]
fn wait_statuses_read_as_a_shell_reports_them(#[case] status: libc::c_int, #[case] code: i32) {
    assert_eq!(exit_code(status), code);
}

#[test]
fn a_failed_call_becomes_its_stage_and_errno() {
    // SAFETY: closing an invalid descriptor only fails with EBADF.
    let ret = unsafe { libc::close(-1) };
    assert_eq!(
        check(ret, Stage::Chdir),
        Err(Fail(Stage::Chdir, libc::EBADF))
    );
    assert_eq!(check(5, Stage::Chdir), Ok(5));
    assert_eq!(check(0, Stage::Chdir), Ok(0));
}

#[test]
fn every_stage_round_trips_and_says_what_failed() {
    let mut descriptions = std::collections::HashSet::new();
    for stage in Stage::ALL {
        assert_eq!(Stage::from_raw(stage as u32), Some(stage));
        assert!(descriptions.insert(stage.describe()), "{stage:?}");
    }
    assert_eq!(Stage::from_raw(0), None);
    assert_eq!(Stage::from_raw(Stage::ALL.len() as u32 + 1), None);
}

#[test]
fn a_record_of_an_unknown_stage_reads_as_the_exec_stage() {
    let record = Record {
        stage: 999,
        errno: libc::ENOENT,
        fatal: 1,
    };
    // SAFETY: Record is plain old data of exactly RECORD_SIZE bytes.
    let bytes: [u8; RECORD_SIZE] = unsafe { std::mem::transmute(record) };
    let decoded = decode(&bytes);
    assert_eq!(decoded.fail, Fail(Stage::Exec, libc::ENOENT));
    assert!(decoded.fatal);
}

#[test]
fn a_failing_child_reports_its_warnings_then_its_stage_and_errno() {
    let pipe = Pipe::new().unwrap();
    let reporter = Reporter::new(&pipe.write);
    let code = in_child(|| {
        reporter.warn(Fail(Stage::MountOverlay, libc::ENODEV));
        reporter.fail(Fail(Stage::SetUid, libc::EPERM))
    });
    assert_eq!(code, EXIT_SETUP_FAILED);
    drop(pipe.write);
    let reports = collect_reports(&pipe.read, SETUP_TIMEOUT).unwrap();
    assert_eq!(reports.warnings, [Fail(Stage::MountOverlay, libc::ENODEV)]);
    assert_eq!(reports.fatal, Some(Fail(Stage::SetUid, libc::EPERM)));
    let error = reports.into_result().unwrap_err().to_string();
    assert!(
        error.contains("sandbox setup failed switching to the workload user"),
        "{error}"
    );
    assert!(error.contains("Operation not permitted"), "{error}");
}

#[test]
fn warnings_alone_are_no_failure() {
    let pipe = Pipe::new().unwrap();
    let reporter = Reporter::new(&pipe.write);
    reporter.warn(Fail(Stage::MountOverlay, libc::ENODEV));
    reporter.close();
    std::mem::forget(pipe.write);
    let reports = collect_reports(&pipe.read, SETUP_TIMEOUT).unwrap();
    assert_eq!(
        reports.into_result().unwrap(),
        [Fail(Stage::MountOverlay, libc::ENODEV)]
    );
}

#[test]
fn exec_closes_the_report_pipe() {
    let pipe = Pipe::new().unwrap();
    let code = in_child(|| {
        let argv = [c"/bin/true".as_ptr(), std::ptr::null()];
        let envp = [std::ptr::null()];
        // SAFETY: argv and envp are NULL-terminated arrays of C strings.
        unsafe { libc::execve(c"/bin/true".as_ptr(), argv.as_ptr(), envp.as_ptr()) };
        127
    });
    assert_eq!(code, 0);
    drop(pipe.write);
    let reports = collect_reports(&pipe.read, SETUP_TIMEOUT).unwrap();
    assert!(reports.fatal.is_none() && reports.warnings.is_empty());
}

#[test]
fn a_short_record_is_an_error() {
    let pipe = Pipe::new().unwrap();
    // SAFETY: writes three readable bytes.
    unsafe { libc::write(pipe.write.as_raw_fd(), [1u8, 2, 3].as_ptr().cast(), 3) };
    drop(pipe.write);
    let error = collect_reports(&pipe.read, SETUP_TIMEOUT).unwrap_err();
    assert_eq!(error.to_string(), "truncated sandbox report (3 bytes)");
}

#[test]
fn waiting_times_out_on_a_silent_child_and_sees_one_that_left() {
    let pipe = Pipe::new().unwrap();
    let error = wait_for_byte(&pipe.read, Duration::from_millis(20)).unwrap_err();
    assert!(error.to_string().contains("timed out"), "{error}");
    let error = collect_reports(&pipe.read, Duration::ZERO).unwrap_err();
    assert!(error.to_string().contains("timed out"), "{error}");
    write_byte(pipe.write.as_raw_fd()).unwrap();
    assert!(wait_for_byte(&pipe.read, SETUP_TIMEOUT).unwrap());
    drop(pipe.write);
    assert!(!wait_for_byte(&pipe.read, SETUP_TIMEOUT).unwrap());
}

#[test]
fn reading_a_closed_or_bad_descriptor_fails() {
    let mut fds = [0; 2];
    // SAFETY: `fds` has room for the two descriptors.
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: closes the write end this test just opened.
    unsafe { libc::close(fds[1]) };
    assert_eq!(read_byte(fds[0]), Err(libc::EPIPE));
    // SAFETY: closes the read end this test just opened.
    unsafe { libc::close(fds[0]) };
    assert_eq!(read_byte(fds[0]), Err(libc::EBADF));
}

#[test]
fn a_byte_reaches_the_other_end_and_none_reaches_a_closed_one() {
    let pipe = Pipe::new().unwrap();
    write_byte(pipe.write.as_raw_fd()).unwrap();
    assert_eq!(read_byte(pipe.read.as_raw_fd()), Ok(()));
    drop(pipe.read);
    // Rust ignores SIGPIPE, so the write fails instead of killing us.
    assert_eq!(write_byte(pipe.write.as_raw_fd()), Err(libc::EPIPE));
}

#[test]
fn pipes_are_closed_on_exec() {
    let pipe = Pipe::new().unwrap();
    for fd in [pipe.read.as_raw_fd(), pipe.write.as_raw_fd()] {
        // SAFETY: F_GETFD only reads the descriptor's flags.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
    }
}

#[test]
fn only_the_kept_descriptors_survive() {
    let (a, b, c) = (
        Pipe::new().unwrap(),
        Pipe::new().unwrap(),
        Pipe::new().unwrap(),
    );
    let keep = a.write.as_raw_fd();
    let gone = [a.read.as_raw_fd(), b.read.as_raw_fd(), c.write.as_raw_fd()];
    let code = in_child(|| {
        // A negative entry, stdout and a repeat keep nothing more.
        close_fds_except([keep, -1, 1, keep]);
        let kept = is_open(keep) && is_open(0) && is_open(1) && is_open(2);
        i32::from(!(kept && gone.iter().all(|&fd| !is_open(fd))))
    });
    assert_eq!(code, 0, "wrong descriptors closed");
}

#[test]
fn closing_an_empty_range_closes_nothing() {
    let pipe = Pipe::new().unwrap();
    let fd = pipe.read.as_raw_fd() as u32;
    close_range(fd + 1, fd);
    assert!(is_open(pipe.read.as_raw_fd()));
}

#[test]
fn the_descriptor_limit_is_the_soft_limit() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid rlimit to fill in.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
        0
    );
    assert_eq!(
        u64::from(descriptor_limit()),
        limit.rlim_cur.min(u64::from(u32::MAX))
    );
}

#[test]
fn a_forked_child_leaves_with_the_status_it_names() {
    assert_eq!(in_child(|| 42), 42);
}
