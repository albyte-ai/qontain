//! Helpers the unit tests share: forked children, unprivileged user
//! namespaces, scratch directories.

use crate::child;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Exit status of a child whose user namespace could not be set up.
pub const NO_USER_NAMESPACE: i32 = 99;
/// Exit status of a child that panicked, as a Rust program's.
pub const PANICKED: i32 = 101;

/// Fork, run `child` (async-signal-safe calls only, no allocation) and
/// return its exit status, shell style. A panic would otherwise unwind
/// into the forked copy of the test harness, which then exits 0.
pub fn in_child(child: impl FnOnce() -> i32) -> i32 {
    // SAFETY: the child only runs `child`, which makes async-signal-safe
    // calls, and then exits.
    match unsafe { libc::fork() } {
        0 => child::exit_now(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(child)).unwrap_or(PANICKED),
        ),
        pid if pid > 0 => wait(pid),
        _ => panic!("fork failed: {}", std::io::Error::last_os_error()),
    }
}

/// Wait for the child `pid` and return its exit status, shell style.
pub fn wait(pid: libc::pid_t) -> i32 {
    let mut status = 0;
    // SAFETY: `status` is a valid place for waitpid to write.
    unsafe { libc::waitpid(pid, &mut status, 0) };
    child::exit_code(status)
}

/// Write `data` to `path` without allocating. Async-signal-safe.
pub fn write_file(path: &CString, data: &[u8]) -> bool {
    // SAFETY: `path` is NUL-terminated; `data` is readable for its length.
    unsafe {
        let fd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return false;
        }
        let written = libc::write(fd, data.as_ptr().cast(), data.len());
        libc::close(fd);
        written == data.len() as isize
    }
}

/// Fork, enter a new user namespace (with the `flags` namespaces besides)
/// in which this process's uid and gid are root, run `child` there and
/// return its exit status; [`NO_USER_NAMESPACE`] if that cannot be done.
pub fn in_user_namespace(flags: libc::c_int, child: impl FnOnce() -> i32) -> i32 {
    // SAFETY: getuid and getgid take no arguments and cannot fail.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let uid_map = format!("0 {uid} 1");
    let gid_map = format!("0 {gid} 1");
    let files = [
        (CString::new("/proc/self/setgroups").unwrap(), &b"deny"[..]),
        (
            CString::new("/proc/self/uid_map").unwrap(),
            uid_map.as_bytes(),
        ),
        (
            CString::new("/proc/self/gid_map").unwrap(),
            gid_map.as_bytes(),
        ),
    ];
    in_child(|| {
        // SAFETY: a forked child is single-threaded, as unsharing a user
        // namespace requires.
        if unsafe { libc::unshare(libc::CLONE_NEWUSER | flags) } != 0 {
            return NO_USER_NAMESPACE;
        }
        if !files.iter().all(|(path, data)| write_file(path, data)) {
            return NO_USER_NAMESPACE;
        }
        child()
    })
}

/// Whether this host lets an unprivileged process mount in a user
/// namespace of its own (some restrict it, e.g. with AppArmor).
pub fn user_namespaces_work() -> bool {
    static WORKS: OnceLock<bool> = OnceLock::new();
    *WORKS.get_or_init(|| {
        let dir = Scratch::new("userns-probe");
        let target = cstring(&dir.0);
        in_user_namespace(libc::CLONE_NEWNS, || {
            // SAFETY: all arguments are NUL-terminated strings or null.
            let mounted = unsafe {
                libc::mount(
                    c"tmpfs".as_ptr(),
                    target.as_ptr(),
                    c"tmpfs".as_ptr(),
                    0,
                    std::ptr::null(),
                )
            };
            i32::from(mounted != 0)
        }) == 0
    })
}

/// Return from the calling test, saying why, unless user namespaces work.
macro_rules! require_user_namespaces {
    () => {
        if !$crate::test_support::user_namespaces_work() {
            eprintln!("SKIP: no unprivileged user namespaces on this host");
            return;
        }
    };
}
pub(crate) use require_user_namespaces;

/// `path` as a C string.
pub fn cstring(path: &Path) -> CString {
    CString::new(path.as_os_str().as_bytes()).unwrap()
}

/// A scratch directory of its own, removed afterwards.
pub struct Scratch(pub PathBuf);

static SCRATCH_COUNT: AtomicUsize = AtomicUsize::new(0);

impl Scratch {
    /// A new empty directory named after `tag`.
    pub fn new(tag: &str) -> Self {
        let n = SCRATCH_COUNT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("qontain-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    /// `name` inside the directory.
    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Whether the test runs as host root, where unprivileged failures do not
/// happen.
pub fn is_root() -> bool {
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { libc::geteuid() == 0 }
}
