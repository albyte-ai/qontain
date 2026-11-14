//! What runs between fork() and execve().
//!
//! The parent is multi-threaded (the runtime is a tokio process), so a
//! forked child inherits whatever locks other threads held: the allocator's,
//! stdio's, tracing's. Until it execs, a child may only make
//! async-signal-safe calls. Everything it needs is therefore prepared before
//! fork, and it reports failure to the parent as a fixed-size record on an
//! O_CLOEXEC pipe, then leaves with `_exit`. A successful execve closes the
//! pipe, so the parent reading end-of-file means the workload is running.

use anyhow::{Result, anyhow, bail};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

/// How long the parent waits for each setup phase of the sandbox.
pub(crate) const SETUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Exit status of a sandbox process whose setup failed.
pub(crate) const EXIT_SETUP_FAILED: i32 = 125;

pub(crate) fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// A pipe whose ends are close-on-exec and closed on drop.
pub(crate) struct Pipe {
    pub read: OwnedFd,
    pub write: OwnedFd,
}

impl Pipe {
    pub fn new() -> Result<Self> {
        let mut fds = [0; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            bail!("pipe2 failed: {}", std::io::Error::last_os_error());
        }
        Ok(unsafe {
            Self {
                read: OwnedFd::from_raw_fd(fds[0]),
                write: OwnedFd::from_raw_fd(fds[1]),
            }
        })
    }
}

/// The step of sandbox setup a report refers to.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    UnshareMountNamespace = 1,
    PrivateMounts,
    MountOverlay,
    BindRoot,
    RemountRootReadOnly,
    OpenRoot,
    MountPoint,
    MountDev,
    DevNode,
    MountDevPts,
    DevSymlink,
    MountShm,
    MountTmp,
    BindVolume,
    RemountVolume,
    UnshareNamespaces,
    SetHostname,
    SignalReady,
    WaitForParent,
    UnshareCgroup,
    Fork,
    MountProc,
    PivotRoot,
    DetachOldRoot,
    Setsid,
    DropCapabilities,
    SetGroups,
    SetGid,
    SetUid,
    Chdir,
    Landlock,
    Seccomp,
    Exec,
    HideHostAncestor,
    MountView,
}

impl Stage {
    const ALL: [Stage; 35] = [
        Stage::UnshareMountNamespace,
        Stage::PrivateMounts,
        Stage::MountOverlay,
        Stage::BindRoot,
        Stage::RemountRootReadOnly,
        Stage::OpenRoot,
        Stage::MountPoint,
        Stage::MountDev,
        Stage::DevNode,
        Stage::MountDevPts,
        Stage::DevSymlink,
        Stage::MountShm,
        Stage::MountTmp,
        Stage::BindVolume,
        Stage::RemountVolume,
        Stage::UnshareNamespaces,
        Stage::SetHostname,
        Stage::SignalReady,
        Stage::WaitForParent,
        Stage::UnshareCgroup,
        Stage::Fork,
        Stage::MountProc,
        Stage::PivotRoot,
        Stage::DetachOldRoot,
        Stage::Setsid,
        Stage::DropCapabilities,
        Stage::SetGroups,
        Stage::SetGid,
        Stage::SetUid,
        Stage::Chdir,
        Stage::Landlock,
        Stage::Seccomp,
        Stage::Exec,
        Stage::HideHostAncestor,
        Stage::MountView,
    ];

    fn from_raw(raw: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|s| *s as u32 == raw)
    }

    pub fn describe(self) -> &'static str {
        match self {
            Stage::UnshareMountNamespace => "creating the sandbox mount namespace",
            Stage::PrivateMounts => "making the sandbox mounts private",
            Stage::MountOverlay => "mounting the overlay root filesystem",
            Stage::BindRoot => "bind-mounting the image root",
            Stage::RemountRootReadOnly => "making the image root read-only",
            Stage::OpenRoot => "opening the sandbox root",
            Stage::MountPoint => {
                "creating a mount point in the sandbox root (a read-only root must \
                 already contain it; symlinks are never followed)"
            }
            Stage::MountDev => "mounting /dev",
            Stage::DevNode => "creating a /dev node",
            Stage::MountDevPts => "mounting /dev/pts",
            Stage::DevSymlink => "creating a /dev symlink",
            Stage::MountShm => "mounting /dev/shm",
            Stage::MountTmp => "mounting /tmp",
            Stage::BindVolume => "bind-mounting a volume",
            Stage::RemountVolume => "applying volume mount flags",
            Stage::UnshareNamespaces => "creating the sandbox namespaces",
            Stage::SetHostname => "setting the sandbox hostname",
            Stage::SignalReady => "signalling the parent",
            Stage::WaitForParent => "waiting for the parent",
            Stage::UnshareCgroup => "creating the cgroup namespace",
            Stage::Fork => "forking a sandbox process",
            Stage::MountProc => "mounting /proc",
            Stage::PivotRoot => "pivoting into the sandbox root",
            Stage::DetachOldRoot => "detaching the host root",
            Stage::Setsid => "starting a new session",
            Stage::DropCapabilities => "dropping capabilities",
            Stage::SetGroups => "clearing supplementary groups",
            Stage::SetGid => "switching to the workload group",
            Stage::SetUid => "switching to the workload user",
            Stage::Chdir => "changing to the working directory",
            Stage::Landlock => "applying the Landlock write policy",
            Stage::Seccomp => "applying the seccomp filter",
            Stage::Exec => "executing the workload",
            Stage::HideHostAncestor => {
                "hiding the host directory the workload cannot search above the image root"
            }
            Stage::MountView => "building the VMM's minimal root",
        }
    }
}

/// A failed step: where, and the errno.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fail(pub Stage, pub i32);

impl Fail {
    /// The current errno, attributed to `stage`.
    pub fn last(stage: Stage) -> Self {
        Self(stage, errno())
    }
}

/// Check a libc return value, turning -1 into a `Fail` for `stage`.
pub(crate) fn check(ret: libc::c_int, stage: Stage) -> Result<libc::c_int, Fail> {
    if ret < 0 {
        Err(Fail::last(stage))
    } else {
        Ok(ret)
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Record {
    stage: u32,
    errno: i32,
    fatal: u32,
}

const RECORD_SIZE: usize = std::mem::size_of::<Record>();

/// The child's end of the report pipe.
#[derive(Clone, Copy)]
pub(crate) struct Reporter {
    fd: RawFd,
}

impl Reporter {
    pub fn new(fd: &OwnedFd) -> Self {
        Self { fd: fd.as_raw_fd() }
    }

    fn send(&self, fail: Fail, fatal: bool) {
        let record = Record {
            stage: fail.0 as u32,
            errno: fail.1,
            fatal: fatal as u32,
        };
        // RECORD_SIZE < PIPE_BUF, so the write is atomic.
        unsafe { libc::write(self.fd, (&record as *const Record).cast(), RECORD_SIZE) };
    }

    pub fn fd(&self) -> RawFd {
        self.fd
    }

    /// Report a non-fatal condition the parent should log.
    pub fn warn(&self, fail: Fail) {
        self.send(fail, false);
    }

    /// Report a fatal failure and exit.
    pub fn fail(&self, fail: Fail) -> ! {
        self.send(fail, true);
        unsafe { libc::_exit(EXIT_SETUP_FAILED) }
    }

    /// Close this process's copy of the pipe.
    pub fn close(&self) {
        unsafe { libc::close(self.fd) };
    }
}

/// What the children reported before the pipe closed.
#[derive(Debug, Default)]
pub(crate) struct Reports {
    pub warnings: Vec<Fail>,
    pub fatal: Option<Fail>,
}

impl Reports {
    pub fn into_result(self) -> Result<Vec<Fail>> {
        match self.fatal {
            Some(fail) => Err(describe(fail)),
            None => Ok(self.warnings),
        }
    }
}

pub(crate) fn describe(fail: Fail) -> anyhow::Error {
    let Fail(stage, errno) = fail;
    anyhow!(
        "sandbox setup failed {}: {}",
        stage.describe(),
        std::io::Error::from_raw_os_error(errno)
    )
}

/// Read reports until every writer has closed the pipe or a fatal report
/// arrives.
pub(crate) fn collect_reports(fd: &OwnedFd, timeout: Duration) -> Result<Reports> {
    let deadline = Instant::now() + timeout;
    let mut reports = Reports::default();
    let mut buf = [0u8; RECORD_SIZE];
    loop {
        match read_with_deadline(fd, &mut buf, deadline)? {
            0 => return Ok(reports),
            n if n == RECORD_SIZE => {
                let record: Record = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast()) };
                let fail = Fail(
                    Stage::from_raw(record.stage).unwrap_or(Stage::Exec),
                    record.errno,
                );
                if record.fatal != 0 {
                    reports.fatal = Some(fail);
                    return Ok(reports);
                }
                reports.warnings.push(fail);
            }
            n => bail!("truncated sandbox report ({n} bytes)"),
        }
    }
}

/// Wait for the single "ready" byte a child writes. Returns false if the
/// child closed the pipe without writing it (it failed or died).
pub(crate) fn wait_for_byte(fd: &OwnedFd, timeout: Duration) -> Result<bool> {
    let mut buf = [0u8; 1];
    Ok(read_with_deadline(fd, &mut buf, Instant::now() + timeout)? == 1)
}

fn read_with_deadline(fd: &OwnedFd, buf: &mut [u8], deadline: Instant) -> Result<usize> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!("timed out waiting for the sandbox to start");
        }
        let mut pollfd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let millis = remaining.as_millis().min(i32::MAX as u128) as i32;
        let ready = unsafe { libc::poll(&mut pollfd, 1, millis.max(1)) };
        if ready < 0 {
            if errno() == libc::EINTR {
                continue;
            }
            bail!("poll failed: {}", std::io::Error::last_os_error());
        }
        if ready == 0 {
            continue;
        }
        let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            if errno() == libc::EINTR {
                continue;
            }
            bail!("read failed: {}", std::io::Error::last_os_error());
        }
        return Ok(n as usize);
    }
}

/// Write one byte, retrying on EINTR. Async-signal-safe.
pub(crate) fn write_byte(fd: RawFd) -> Result<(), i32> {
    loop {
        let n = unsafe { libc::write(fd, [1u8].as_ptr().cast(), 1) };
        if n == 1 {
            return Ok(());
        }
        if n < 0 && errno() == libc::EINTR {
            continue;
        }
        return Err(if n < 0 { errno() } else { libc::EPIPE });
    }
}

/// Read one byte, retrying on EINTR. Async-signal-safe.
pub(crate) fn read_byte(fd: RawFd) -> Result<(), i32> {
    let mut buf = [0u8; 1];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), 1) };
        if n == 1 {
            return Ok(());
        }
        if n < 0 && errno() == libc::EINTR {
            continue;
        }
        return Err(if n < 0 { errno() } else { libc::EPIPE });
    }
}

/// Close every descriptor above stderr except `keep`. A forked sandbox
/// process that never execs would otherwise hold the parent's sockets
/// (listeners of other agents' port forwards) and other sandboxes' setup
/// pipes for its whole life; close-on-exec does not help it.
/// Async-signal-safe.
pub(crate) fn close_fds_except<const N: usize>(keep: [RawFd; N]) {
    // A negative entry keeps nothing; cast, it would have wrapped to the
    // top of the range and the next bound past it to 0.
    let mut keep = keep.map(|fd| u32::try_from(fd).unwrap_or(0));
    keep.sort_unstable();
    let mut low: u32 = 3;
    for fd in keep {
        if fd >= low {
            close_range(low, fd - 1);
            low = fd + 1;
        }
    }
    close_range(low, u32::MAX);
}

/// close_range(2), or a close() loop where the kernel lacks it (< 5.9).
fn close_range(first: u32, last: u32) {
    if first > last {
        return;
    }
    if unsafe { libc::syscall(libc::SYS_close_range, first, last, 0u32) } == 0 {
        return;
    }
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    let max = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0 {
        limit.rlim_cur.min(u64::from(u32::MAX)) as u32
    } else {
        1024
    };
    for fd in first..=last.min(max.saturating_sub(1)) {
        unsafe { libc::close(fd as RawFd) };
    }
}

/// `/proc/self/fd/<fd>` as a NUL-terminated string, built without
/// allocating, for mounting onto a path that was resolved as an fd.
pub(crate) struct FdPath {
    buf: [u8; 32],
}

impl FdPath {
    pub fn new(fd: RawFd) -> Self {
        const PREFIX: &[u8] = b"/proc/self/fd/";
        let mut buf = [0u8; 32];
        buf[..PREFIX.len()].copy_from_slice(PREFIX);
        let mut digits = [0u8; 10];
        let mut n = fd.max(0) as u32;
        let mut len = 0;
        loop {
            digits[len] = b'0' + (n % 10) as u8;
            len += 1;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        for i in 0..len {
            buf[PREFIX.len() + i] = digits[len - 1 - i];
        }
        Self { buf }
    }

    pub fn as_ptr(&self) -> *const libc::c_char {
        self.buf.as_ptr().cast()
    }
}

/// Exit status of a waited-for process, shell style.
pub(crate) fn exit_code(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fd_paths_are_nul_terminated_decimal() {
        for (fd, expected) in [
            (0, "/proc/self/fd/0"),
            (7, "/proc/self/fd/7"),
            (1234, "/proc/self/fd/1234"),
        ] {
            let path = FdPath::new(fd);
            let s = unsafe { std::ffi::CStr::from_ptr(path.as_ptr()) };
            assert_eq!(s.to_str().unwrap(), expected);
        }
    }

    #[test]
    fn a_failing_child_reports_its_stage_and_errno() {
        let pipe = Pipe::new().unwrap();
        let reporter = Reporter::new(&pipe.write);
        match unsafe { libc::fork() } {
            0 => {
                reporter.warn(Fail(Stage::MountOverlay, libc::ENODEV));
                reporter.fail(Fail(Stage::SetUid, libc::EPERM));
            }
            pid if pid > 0 => {
                drop(pipe.write);
                let reports = collect_reports(&pipe.read, SETUP_TIMEOUT).unwrap();
                assert_eq!(
                    reports.warnings,
                    vec![Fail(Stage::MountOverlay, libc::ENODEV)]
                );
                assert_eq!(reports.fatal, Some(Fail(Stage::SetUid, libc::EPERM)));
                let err = reports.into_result().unwrap_err().to_string();
                assert!(err.contains("switching to the workload user"), "{err}");
                let mut status = 0;
                unsafe { libc::waitpid(pid, &mut status, 0) };
                assert_eq!(exit_code(status), EXIT_SETUP_FAILED);
            }
            _ => panic!("fork failed"),
        }
    }

    #[test]
    fn exec_closes_the_report_pipe() {
        let pipe = Pipe::new().unwrap();
        match unsafe { libc::fork() } {
            0 => unsafe {
                let argv = [c"/bin/true".as_ptr(), std::ptr::null()];
                let envp = [std::ptr::null()];
                libc::execve(c"/bin/true".as_ptr(), argv.as_ptr(), envp.as_ptr());
                libc::_exit(127)
            },
            pid if pid > 0 => {
                drop(pipe.write);
                let reports = collect_reports(&pipe.read, SETUP_TIMEOUT).unwrap();
                assert!(reports.fatal.is_none() && reports.warnings.is_empty());
                unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
            }
            _ => panic!("fork failed"),
        }
    }

    #[test]
    fn waiting_times_out_on_a_silent_child() {
        let pipe = Pipe::new().unwrap();
        let err = wait_for_byte(&pipe.read, Duration::from_millis(50)).unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");
        drop(pipe.write);
        assert!(!wait_for_byte(&pipe.read, SETUP_TIMEOUT).unwrap());
    }

    #[test]
    fn only_the_kept_descriptors_survive() {
        let (a, b, c) = (
            Pipe::new().unwrap(),
            Pipe::new().unwrap(),
            Pipe::new().unwrap(),
        );
        let (keep, gone) = (
            a.write.as_raw_fd(),
            [a.read.as_raw_fd(), b.read.as_raw_fd(), c.write.as_raw_fd()],
        );
        match unsafe { libc::fork() } {
            0 => {
                close_fds_except([keep, -1, 1, keep]);
                let open = |fd| unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0;
                let ok = open(keep) && open(1) && open(2) && gone.iter().all(|&fd| !open(fd));
                unsafe { libc::_exit(if ok { 0 } else { 1 }) }
            }
            pid => {
                let mut status = 0;
                unsafe { libc::waitpid(pid, &mut status, 0) };
                assert_eq!(exit_code(status), 0, "wrong descriptors closed");
            }
        }
    }

    #[test]
    fn every_stage_round_trips() {
        for stage in Stage::ALL {
            assert_eq!(Stage::from_raw(stage as u32), Some(stage));
        }
    }
}
