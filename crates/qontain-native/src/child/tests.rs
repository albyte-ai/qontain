use super::*;
use crate::test_support::in_child;
use rstest::rstest;
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter};
use std::collections::BTreeMap;
use std::os::unix::thread::JoinHandleExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, Once, mpsc};

/// The signal the interruption tests send. Its handler is installed
/// without SA_RESTART, so a blocked call it interrupts fails with EINTR.
const INTERRUPT_SIGNAL: libc::c_int = libc::SIGUSR1;
/// The system calls libc's poll() blocks in.
const POLL_CALLS: &[libc::c_long] = &[
    #[cfg(target_arch = "x86_64")]
    libc::SYS_poll,
    libc::SYS_ppoll,
];
/// How long a test waits before it looks at a thread's state again.
const RECHECK_INTERVAL: Duration = Duration::from_millis(1);
/// How long a test waits on a descriptor it expects no byte from.
const BRIEF_TIMEOUT: Duration = Duration::from_millis(20);

static INTERRUPTS_HANDLED: AtomicUsize = AtomicUsize::new(0);
/// The interruption tests share the signal and its count, so they run one
/// at a time.
static INTERRUPTING: Mutex<()> = Mutex::new(());

extern "C" fn count_interrupt(_: libc::c_int) {
    INTERRUPTS_HANDLED.fetch_add(1, Ordering::SeqCst);
}

fn install_interrupt_handler() {
    static INSTALLED: Once = Once::new();
    INSTALLED.call_once(|| {
        // SAFETY: `action` is fully initialised before sigaction reads it,
        // and the handler only increments an atomic.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = count_interrupt as extern "C" fn(libc::c_int) as usize;
            libc::sigemptyset(&mut action.sa_mask);
            assert_eq!(
                libc::sigaction(INTERRUPT_SIGNAL, &action, std::ptr::null_mut()),
                0
            );
        }
    });
}

fn is_open(fd: RawFd) -> bool {
    // SAFETY: F_GETFD only reads the descriptor's flags.
    unsafe { libc::fcntl(fd, libc::F_GETFD) >= 0 }
}

/// Whether thread `tid` of this process is blocked in one of `calls`.
fn is_blocked_in(tid: libc::pid_t, calls: &[libc::c_long]) -> bool {
    std::fs::read_to_string(format!("/proc/self/task/{tid}/syscall"))
        .ok()
        .and_then(|state| state.split_whitespace().next()?.parse().ok())
        .is_some_and(|call| calls.contains(&call))
}

fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + SETUP_TIMEOUT;
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        std::thread::sleep(RECHECK_INTERVAL);
    }
}

/// Run `call` on a thread of its own; once it blocks in one of `calls`,
/// interrupt it with a signal and see it block there again; then run
/// `release` and return what `call` returned.
fn interrupted<T: std::fmt::Debug + Send + 'static>(
    calls: &[libc::c_long],
    call: impl FnOnce() -> T + Send + 'static,
    release: impl FnOnce(),
) -> T {
    let _one_at_a_time = INTERRUPTING.lock().unwrap_or_else(|e| e.into_inner());
    install_interrupt_handler();
    let (tid_sender, tid) = mpsc::channel();
    let (result_sender, result) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        // SAFETY: gettid takes no arguments and cannot fail. It is called
        // directly because glibc before 2.30 has no wrapper.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) } as libc::pid_t;
        tid_sender.send(tid).unwrap();
        let _ = result_sender.send(call());
    });
    let tid = tid.recv().unwrap();
    wait_until("the call blocks", || is_blocked_in(tid, calls));
    let handled = INTERRUPTS_HANDLED.load(Ordering::SeqCst);
    // SAFETY: the thread has not been joined, so its handle is valid.
    assert_eq!(
        unsafe { libc::pthread_kill(thread.as_pthread_t(), INTERRUPT_SIGNAL) },
        0
    );
    wait_until("the signal is handled", || {
        INTERRUPTS_HANDLED.load(Ordering::SeqCst) > handled
    });
    let deadline = Instant::now() + SETUP_TIMEOUT;
    while !is_blocked_in(tid, calls) {
        if let Ok(returned) = result.try_recv() {
            panic!("the interrupted call returned {returned:?} instead of being made again");
        }
        assert!(Instant::now() < deadline, "the interrupted call hangs");
        std::thread::sleep(RECHECK_INTERVAL);
    }
    release();
    result
        .recv_timeout(SETUP_TIMEOUT)
        .expect("the call never returned")
}

#[rstest]
#[case(0, "/proc/self/fd/0")]
#[case(7, "/proc/self/fd/7")]
#[case(1234, "/proc/self/fd/1234")]
#[case(i32::MAX, "/proc/self/fd/2147483647")]
#[case::negative(-1, "/proc/self/fd/0")]
fn fd_paths_are_nul_terminated_decimal(#[case] fd: RawFd, #[case] expected: &str) {
    assert_eq!(FdPath::new(fd).as_c_str().to_str().unwrap(), expected);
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
    assert_eq!(reporter.fd(), pipe.write.as_raw_fd());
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
    let error = wait_for_byte(&pipe.read, BRIEF_TIMEOUT).unwrap_err();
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
    assert_eq!(write_byte(-1), Err(libc::EBADF));
}

#[rstest]
#[case::a_byte_arrives(true, Ok(()))]
#[case::the_writer_leaves(false, Err(libc::EPIPE))]
fn an_interrupted_read_waits_on_for_the_byte_or_the_end(
    #[case] writes: bool,
    #[case] expected: Result<(), i32>,
) {
    let Pipe { read, write } = Pipe::new().unwrap();
    let fd = read.as_raw_fd();
    let result = interrupted(
        &[libc::SYS_read],
        move || read_byte(fd),
        move || {
            if writes {
                write_byte(write.as_raw_fd()).unwrap();
            }
            drop(write);
        },
    );
    assert_eq!(result, expected);
    drop(read);
}

#[test]
fn an_interrupted_write_waits_on_for_room_in_the_pipe() {
    let pipe = Pipe::new().unwrap();
    let (read, write) = (pipe.read.as_raw_fd(), pipe.write.as_raw_fd());
    // SAFETY: F_GETPIPE_SZ only reads the pipe's capacity.
    let capacity = unsafe { libc::fcntl(write, libc::F_GETPIPE_SZ) } as usize;
    let mut contents = vec![0u8; capacity];
    // SAFETY: `contents` is readable for its whole length.
    let filled = unsafe { libc::write(write, contents.as_ptr().cast(), capacity) };
    assert_eq!(filled as usize, capacity);
    let result = interrupted(
        &[libc::SYS_write],
        move || write_byte(write),
        || {
            // SAFETY: `contents` is writable for its whole length.
            let drained = unsafe { libc::read(read, contents.as_mut_ptr().cast(), capacity) };
            assert_eq!(drained as usize, capacity);
        },
    );
    assert_eq!(result, Ok(()));
}

#[test]
fn an_interrupted_wait_waits_on_for_the_byte() {
    let Pipe { read, write } = Pipe::new().unwrap();
    let result = interrupted(
        POLL_CALLS,
        move || wait_for_byte(&read, SETUP_TIMEOUT).map_err(|e| e.to_string()),
        || write_byte(write.as_raw_fd()).unwrap(),
    );
    assert_eq!(result, Ok(true));
}

#[test]
fn a_descriptor_that_cannot_be_read_fails_the_wait_at_once() {
    let directory = OwnedFd::from(std::fs::File::open(std::env::temp_dir()).unwrap());
    let error = wait_for_byte(&directory, BRIEF_TIMEOUT)
        .unwrap_err()
        .to_string();
    assert!(error.starts_with("read failed"), "{error}");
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
fn a_one_descriptor_range_closes_that_descriptor() {
    let pipe = Pipe::new().unwrap();
    let fd = pipe.read.as_raw_fd();
    let code = in_child(|| {
        close_range(fd as u32, fd as u32);
        i32::from(is_open(fd))
    });
    assert_eq!(code, 0, "descriptor {fd} stayed open");
}

#[test]
fn without_close_range_the_descriptors_are_closed_one_by_one() {
    let arch = std::env::consts::ARCH.try_into().unwrap();
    let rules = BTreeMap::from([(libc::SYS_close_range, vec![])]);
    let errno = SeccompAction::Errno(libc::ENOSYS as u32);
    let without_close_range: BpfProgram =
        SeccompFilter::new(rules, SeccompAction::Allow, errno, arch)
            .unwrap()
            .try_into()
            .unwrap();
    let pipe = Pipe::new().unwrap();
    let ends = [pipe.read.as_raw_fd(), pipe.write.as_raw_fd()];
    let (first, last) = (ends[0].min(ends[1]), ends[0].max(ends[1]));
    let code = in_child(|| {
        if seccompiler::apply_filter(&without_close_range).is_err() {
            return 2;
        }
        close_range(first as u32, last as u32);
        i32::from(ends.iter().any(|&fd| is_open(fd)))
    });
    assert_eq!(code, 0, "the fallback left a descriptor open");
}

#[test]
fn the_descriptor_limit_is_the_soft_limit() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid rlimit to fill in.
    let read = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
    assert_eq!(read, 0);
    assert_eq!(
        u64::from(descriptor_limit()),
        limit.rlim_cur.min(u64::from(u32::MAX))
    );
}

#[test]
fn a_forked_child_leaves_with_the_status_it_names() {
    assert_eq!(in_child(|| 42), 42);
}

/// What an unwritten pattern buffer holds.
const UNWRITTEN: u8 = 0xff;

#[rstest]
#[case::in_a_directory("/tmp/cov/%p.profraw", 32, Some("/tmp/cov//%p.profraw"))]
#[case::an_exact_fit("a/b", 5, Some("a//b"))]
#[case::one_byte_short("a/b", 4, None)]
#[case::without_a_directory("cov.profraw", 32, None)]
fn a_childs_profile_pattern_has_one_more_slash_before_its_file_name(
    #[case] original: &str,
    #[case] capacity: usize,
    #[case] expected: Option<&str>,
) {
    let mut buffer = vec![UNWRITTEN; capacity];
    let written = write_child_profile_pattern(original.as_bytes(), &mut buffer);
    assert_eq!(written, expected.is_some());
    match expected {
        Some(pattern) => assert_eq!(
            &buffer[..=pattern.len()],
            [pattern.as_bytes(), &[0]].concat()
        ),
        None => assert!(buffer.iter().all(|&b| b == UNWRITTEN)),
    }
}
