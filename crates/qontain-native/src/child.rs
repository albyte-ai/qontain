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
use std::ffi::CStr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

/// How long the parent waits for each setup phase of the sandbox.
pub(crate) const SETUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Exit status of a sandbox process whose setup failed.
pub(crate) const EXIT_SETUP_FAILED: i32 = 125;

/// The first descriptor a child may close: stdin, stdout and stderr stay.
const FIRST_INHERITED_FD: u32 = 3;
/// Descriptors closed one by one when the kernel lacks close_range (< 5.9)
/// and the descriptor limit cannot be read.
const FALLBACK_FD_LIMIT: u32 = 1024;
/// Exit status of a process killed by a signal, as shells report it:
/// this plus the signal number.
const SIGNALLED_STATUS_BASE: i32 = 128;
/// Exit status of a process that neither exited nor was killed.
const UNKNOWN_STATUS: i32 = 1;

/// The calling thread's errno.
pub(crate) fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// End a forked process at once, without the exit handlers and stdio
/// flushing that only the parent may run.
pub(crate) fn exit_now(code: i32) -> ! {
    #[cfg(coverage)]
    write_coverage();
    // SAFETY: _exit takes an integer and ends the process.
    unsafe { libc::_exit(code) }
}

/// Write an instrumented build's coverage counters, which the exit handlers
/// `exit_now` skips would have written.
#[cfg(coverage)]
fn write_coverage() {
    unsafe extern "C" {
        fn __llvm_profile_set_filename(pattern: *const libc::c_char);
        fn __llvm_profile_write_file() -> libc::c_int;
    }
    // The runtime expands the file name's %p when a pattern is set, and
    // ignores a pattern equal to the one it has: set the same file with
    // one more '/' before its name, or this process would write its
    // parent's file, which the parent's own write at exit then replaces.
    static mut PATTERN: [u8; PROFILE_PATTERN_CAPACITY] = [0; PROFILE_PATTERN_CAPACITY];
    // SAFETY: every -C instrument-coverage build links the profiler runtime
    // that defines both; getenv returns a NUL-terminated string or null.
    // Only this single-threaded forked process touches PATTERN. None of it
    // is async-signal-safe; coverage builds are test builds, where that
    // risk is accepted.
    unsafe {
        let pattern = libc::getenv(c"LLVM_PROFILE_FILE".as_ptr());
        if !pattern.is_null() {
            let original = std::ffi::CStr::from_ptr(pattern).to_bytes();
            let buffer = &mut *std::ptr::addr_of_mut!(PATTERN);
            if write_child_profile_pattern(original, buffer) {
                __llvm_profile_set_filename(buffer.as_ptr().cast());
            }
        }
        __llvm_profile_write_file();
    }
}

/// Room for the coverage profile pattern of a forked child.
#[cfg(coverage)]
const PROFILE_PATTERN_CAPACITY: usize = libc::PATH_MAX as usize;

/// Write `original` into `buffer` with one more '/' before its file name,
/// NUL-terminated. False, leaving `buffer` alone, if `original` has no '/'
/// or the result does not fit.
#[cfg(any(coverage, test))]
fn write_child_profile_pattern(original: &[u8], buffer: &mut [u8]) -> bool {
    let Some(slash) = original.iter().rposition(|&b| b == b'/') else {
        return false;
    };
    if original.len() + 2 > buffer.len() {
        return false;
    }
    buffer[..=slash].copy_from_slice(&original[..=slash]);
    buffer[slash + 1] = b'/';
    buffer[slash + 2..original.len() + 1].copy_from_slice(&original[slash + 1..]);
    buffer[original.len() + 1] = 0;
    true
}

/// A pipe whose ends are close-on-exec and closed on drop.
pub(crate) struct Pipe {
    pub read: OwnedFd,
    pub write: OwnedFd,
}

impl Pipe {
    /// A new pipe.
    pub fn new() -> Result<Self> {
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two descriptors pipe2 writes.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            bail!("pipe2 failed: {}", std::io::Error::last_os_error());
        }
        // SAFETY: pipe2 succeeded, so both are open descriptors owned by
        // nothing else.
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
    Stdio,
}

impl Stage {
    const ALL: [Stage; 36] = [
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
        Stage::Stdio,
    ];

    fn from_raw(raw: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|s| *s as u32 == raw)
    }

    /// What the sandbox was doing, for an error message.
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
            Stage::Stdio => "connecting the workload's standard input and output",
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
    /// Report on the pipe end `fd`.
    pub fn new(fd: &OwnedFd) -> Self {
        Self { fd: fd.as_raw_fd() }
    }

    fn send(&self, fail: Fail, fatal: bool) {
        let record = Record {
            stage: fail.0 as u32,
            errno: fail.1,
            fatal: fatal as u32,
        };
        // SAFETY: `record` is RECORD_SIZE readable bytes. RECORD_SIZE is
        // below PIPE_BUF, so the write is atomic and never interleaves
        // with another process's record.
        unsafe { libc::write(self.fd, (&record as *const Record).cast(), RECORD_SIZE) };
    }

    /// The pipe end reports go to.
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
        exit_now(EXIT_SETUP_FAILED)
    }

    /// Close this process's copy of the pipe.
    pub fn close(&self) {
        // SAFETY: closes this process's copy of the report pipe, which
        // nothing in it uses afterwards.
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
    /// The warnings, or the fatal failure as an error.
    pub fn into_result(self) -> Result<Vec<Fail>> {
        match self.fatal {
            Some(fail) => Err(describe(fail)),
            None => Ok(self.warnings),
        }
    }
}

/// A failure as the error the sandbox's start returns.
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
            RECORD_SIZE => {
                let fail = decode(&buf);
                if fail.fatal {
                    reports.fatal = Some(fail.fail);
                    return Ok(reports);
                }
                reports.warnings.push(fail.fail);
            }
            n => bail!("truncated sandbox report ({n} bytes)"),
        }
    }
}

/// A decoded report record.
struct Decoded {
    fail: Fail,
    fatal: bool,
}

/// A record as read from the pipe. A stage this build does not know is
/// reported as the exec stage.
fn decode(buf: &[u8; RECORD_SIZE]) -> Decoded {
    // SAFETY: `buf` holds RECORD_SIZE bytes and every bit pattern is a
    // valid Record (three 32-bit integers).
    let record: Record = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast()) };
    Decoded {
        fail: Fail(
            Stage::from_raw(record.stage).unwrap_or(Stage::Exec),
            record.errno,
        ),
        fatal: record.fatal != 0,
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
        // SAFETY: `pollfd` is one valid pollfd for the duration of the call.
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
        // SAFETY: `buf` is writable for its whole length.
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
        // SAFETY: the source is one readable byte.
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

/// Read one byte, retrying on EINTR; EPIPE at end-of-file.
/// Async-signal-safe.
pub(crate) fn read_byte(fd: RawFd) -> Result<(), i32> {
    let mut buf = [0u8; 1];
    loop {
        // SAFETY: `buf` is one writable byte.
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

/// Close every descriptor above stderr except `keep` (negative entries
/// keep nothing). A forked sandbox process that never execs would
/// otherwise hold the parent's sockets (listeners of other agents' port
/// forwards) and other sandboxes' setup pipes for its whole life;
/// close-on-exec does not help it. Async-signal-safe.
pub(crate) fn close_fds_except<const N: usize>(keep: [RawFd; N]) {
    let mut keep = keep.map(|fd| u32::try_from(fd).unwrap_or(0));
    keep.sort_unstable();
    let mut low = FIRST_INHERITED_FD;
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
    // SAFETY: close_range takes integers; closing descriptors this process
    // owns is what the caller asked for.
    if unsafe { libc::syscall(libc::SYS_close_range, first, last, 0u32) } == 0 {
        return;
    }
    for fd in first..=last.min(descriptor_limit().saturating_sub(1)) {
        // SAFETY: as above, one descriptor at a time.
        unsafe { libc::close(fd as RawFd) };
    }
}

/// RLIMIT_NOFILE's soft limit: no descriptor is at or above it.
fn descriptor_limit() -> u32 {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid rlimit to fill in.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return FALLBACK_FD_LIMIT;
    }
    limit.rlim_cur.min(u64::from(u32::MAX)) as u32
}

/// `/proc/self/fd/<fd>` as a NUL-terminated string, built without
/// allocating, for mounting onto a path that was resolved as an fd.
pub(crate) struct FdPath {
    buf: [u8; 32],
}

impl FdPath {
    /// The path of `fd` (0 for a negative one).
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

    /// The path.
    pub fn as_c_str(&self) -> &CStr {
        CStr::from_bytes_until_nul(&self.buf)
            .expect("the buffer is longer than the prefix and any fd's digits")
    }
}

/// Exit status of a waited-for process, shell style.
pub(crate) fn exit_code(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        SIGNALLED_STATUS_BASE + libc::WTERMSIG(status)
    } else {
        UNKNOWN_STATUS
    }
}

#[cfg(test)]
mod tests;
