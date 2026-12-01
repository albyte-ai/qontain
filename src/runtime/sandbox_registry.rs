//! The live native and microVM sandboxes this process holds, and a reaper
//! per sandbox that records its exit status the moment it exits.
//!
//! Without the reaper an exited agent stays a zombie until someone polls
//! it, and a zombie still answers `kill(pid, 0)`: supervise and `ps` would
//! take it for running, and stop would wait the full grace period on it.

#![cfg_attr(not(any(native_sandbox, krun_any)), allow(dead_code))]

use anyhow::Result;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use tokio::sync::watch;

/// The exit status of a process killed by signal `n` is this plus `n`, as
/// in a shell.
#[cfg(any(krun_macos, test))]
const SIGNALLED_EXIT_BASE: i32 = 128;
/// The status recorded for an agent whose real status is not known: its
/// sandbox was released, or it exited without a code or signal.
const UNKNOWN_EXIT: i32 = -1;
/// `poll` timeout: none.
#[cfg(target_os = "linux")]
const POLL_FOREVER: i32 = -1;

/// The process that is the agent, which this process forked and must reap.
pub(crate) trait SandboxProcess: Send {
    fn pid(&self) -> u32;
    /// Reap the process if it has exited, returning its exit status.
    fn try_wait(&mut self) -> Result<Option<i32>>;
}

#[cfg(native_sandbox)]
impl SandboxProcess for qontain_native::NativeContainer {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn try_wait(&mut self) -> Result<Option<i32>> {
        qontain_native::NativeContainer::try_wait(self)
    }
}

/// A plain child process (the macOS vsock-only VMM), killed and reaped on
/// drop.
#[cfg(any(krun_macos, test))]
pub(crate) struct ChildProcess {
    child: std::process::Child,
    status: Option<i32>,
}

#[cfg(any(krun_macos, test))]
impl ChildProcess {
    pub(crate) fn new(child: std::process::Child) -> Self {
        Self {
            child,
            status: None,
        }
    }
}

#[cfg(any(krun_macos, test))]
impl SandboxProcess for ChildProcess {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn try_wait(&mut self) -> Result<Option<i32>> {
        if let Some(status) = self.status {
            return Ok(Some(status));
        }
        let Some(status) = self.child.try_wait()? else {
            return Ok(None);
        };
        use std::os::unix::process::ExitStatusExt;
        let code = status
            .code()
            .or_else(|| status.signal().map(|s| SIGNALLED_EXIT_BASE + s))
            .unwrap_or(UNKNOWN_EXIT);
        self.status = Some(code);
        Ok(Some(code))
    }
}

#[cfg(any(krun_macos, test))]
impl Drop for ChildProcess {
    fn drop(&mut self) {
        if self.status.is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// A live agent: its process, then what must outlive it and be released
/// after it (published ports, broker listeners, its root filesystem). Fields
/// drop in order, and so do `resources`.
pub(crate) struct Sandbox {
    pub process: Box<dyn SandboxProcess>,
    pub resources: Vec<Box<dyn Send>>,
}

impl Sandbox {
    pub(crate) fn new(process: impl SandboxProcess + 'static) -> Self {
        Self {
            process: Box::new(process),
            resources: Vec::new(),
        }
    }

    pub(crate) fn hold(&mut self, resource: impl Send + 'static) {
        self.resources.push(Box::new(resource));
    }
}

pub(crate) struct Entry {
    pub id: String,
    pub name: String,
    pub pid: u32,
    sandbox: Mutex<Option<Sandbox>>,
    exit: watch::Sender<Option<i32>>,
}

impl Entry {
    /// The exit status once the agent has exited.
    pub(crate) fn exit_status(&self) -> Option<i32> {
        if let Some(code) = *self.exit.borrow() {
            return Some(code);
        }
        self.poll()
    }

    fn poll(&self) -> Option<i32> {
        let mut sandbox = self.sandbox.lock().unwrap_or_else(|e| e.into_inner());
        let code = match sandbox.as_mut() {
            Some(s) => s.process.try_wait().ok().flatten(),
            None => Some(UNKNOWN_EXIT),
        };
        drop(sandbox);
        if let Some(code) = code {
            self.exit.send_if_modified(|exit| {
                let unset = exit.is_none();
                exit.get_or_insert(code);
                unset
            });
        }
        code
    }

    /// Wait up to `timeout` for the agent to exit.
    pub(crate) async fn wait_exit(&self, timeout: std::time::Duration) -> Option<i32> {
        let mut rx = self.exit.subscribe();
        let wait = rx.wait_for(|exit| exit.is_some());
        match tokio::time::timeout(timeout, wait).await {
            Ok(Ok(code)) => *code,
            _ => self.exit_status(),
        }
    }

    /// Wait for the agent to exit, however long that takes.
    pub(crate) async fn exited(&self) -> Option<i32> {
        let mut rx = self.exit.subscribe();
        let _ = rx.wait_for(|exit| exit.is_some()).await;
        self.exit_status()
    }

    /// Signal the agent's process unless it has exited. While the sandbox
    /// holds it unreaped, the pid cannot have been reused.
    pub(crate) fn signal(&self, signal: nix::sys::signal::Signal) -> bool {
        let mut sandbox = self.sandbox.lock().unwrap_or_else(|e| e.into_inner());
        let Some(s) = sandbox.as_mut() else {
            return false;
        };
        if !matches!(s.process.try_wait(), Ok(None)) {
            return false;
        }
        crate::state::signal_target(self.pid)
            .is_some_and(|pid| nix::sys::signal::kill(pid, signal).is_ok())
    }

    /// Take the sandbox out to release it (kill the agent if still alive,
    /// remove its network, cgroup, root filesystem). The caller drops it,
    /// off the async workers: that teardown runs `ip`, `iptables` and
    /// `umount`.
    pub(crate) fn take_sandbox(&self) -> Option<Sandbox> {
        let sandbox = self
            .sandbox
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        self.exit.send_if_modified(|exit| {
            let unset = exit.is_none();
            exit.get_or_insert(UNKNOWN_EXIT);
            unset
        });
        sandbox
    }
}

/// Release a sandbox off the async workers: its teardown kills and reaps
/// the agent and runs `ip`, `iptables` and `umount`.
pub(crate) async fn release(sandbox: Sandbox) {
    let _ = tokio::task::spawn_blocking(move || drop(sandbox)).await;
}

/// Holds a value whose drop blocks (a sandbox, an agent root) and drops it
/// on the blocking pool if it is dropped inside the runtime, e.g. on an
/// early `?` return.
#[cfg(krun_any)]
pub(crate) struct BlockingDrop<T: Send + 'static>(Option<T>);

#[cfg(krun_any)]
impl<T: Send + 'static> BlockingDrop<T> {
    pub(crate) fn new(value: T) -> Self {
        Self(Some(value))
    }

    pub(crate) fn get(&self) -> &T {
        self.0.as_ref().expect("taken only by into_inner")
    }

    pub(crate) fn get_mut(&mut self) -> &mut T {
        self.0.as_mut().expect("taken only by into_inner")
    }

    pub(crate) fn into_inner(mut self) -> T {
        self.0.take().expect("taken only by into_inner")
    }
}

#[cfg(krun_any)]
impl<T: Send + 'static> Drop for BlockingDrop<T> {
    fn drop(&mut self) {
        let Some(value) = self.0.take() else {
            return;
        };
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => drop(handle.spawn_blocking(move || drop(value))),
            Err(_) => drop(value),
        }
    }
}

#[derive(Default)]
pub(crate) struct SandboxRegistry {
    entries: Mutex<HashMap<String, Arc<Entry>>>,
}

impl SandboxRegistry {
    /// Hold `sandbox` for agent `id` and start reaping it.
    pub(crate) fn insert(&self, id: &str, name: &str, sandbox: Sandbox) -> Arc<Entry> {
        let pid = sandbox.process.pid();
        let entry = Arc::new(Entry {
            id: id.to_string(),
            name: name.to_string(),
            pid,
            sandbox: Mutex::new(Some(sandbox)),
            exit: watch::channel(None).0,
        });
        spawn_reaper(pid, Arc::downgrade(&entry));
        self.lock().insert(id.to_string(), entry.clone());
        entry
    }

    pub(crate) fn get(&self, id_or_name: &str) -> Option<Arc<Entry>> {
        let entries = self.lock();
        entries
            .get(id_or_name)
            .or_else(|| entries.values().find(|e| e.name == id_or_name))
            .cloned()
    }

    /// Remove the agent's entry, looked up by id or by name.
    pub(crate) fn take(&self, id_or_name: &str) -> Option<Arc<Entry>> {
        let mut entries = self.lock();
        let key = if entries.contains_key(id_or_name) {
            id_or_name.to_string()
        } else {
            entries.values().find(|e| e.name == id_or_name)?.id.clone()
        };
        entries.remove(&key)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<Entry>>> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Wait on a thread of its own (a detached OS thread never holds up runtime
/// shutdown) until `pid` exits, then reap it through its sandbox so the
/// owner records the real status.
fn spawn_reaper(pid: u32, entry: Weak<Entry>) {
    let watcher = ExitWatcher::open(pid);
    let spawned = std::thread::Builder::new()
        .name(format!("qontain-reap-{pid}"))
        .spawn(move || {
            watcher.wait();
            if let Some(entry) = entry.upgrade() {
                entry.poll();
            }
        });
    if let Err(e) = spawned {
        tracing::warn!(pid, error = %e, "cannot start a reaper; exit is noticed when polled");
    }
}

/// Blocks until a child exits without reaping it. On Linux a pidfd names
/// the exact process, so a reaped-and-reused pid cannot be confused with
/// it; elsewhere `waitid(WNOWAIT)` on our own child does the same.
struct ExitWatcher {
    pid: u32,
    #[cfg(target_os = "linux")]
    pidfd: Option<std::os::fd::OwnedFd>,
}

impl ExitWatcher {
    fn open(pid: u32) -> Self {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::FromRawFd;
            // SAFETY: pidfd_open takes a pid and flags and returns a new fd
            // or -1; it touches no memory of ours.
            let fd = unsafe { nix::libc::syscall(nix::libc::SYS_pidfd_open, pid, 0) };
            // SAFETY: a non-negative return is a fresh fd nothing else owns.
            let pidfd = (fd >= 0).then(|| unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) });
            Self { pid, pidfd }
        }
        #[cfg(not(target_os = "linux"))]
        Self { pid }
    }

    fn wait(self) {
        #[cfg(target_os = "linux")]
        if let Some(pidfd) = &self.pidfd {
            return wait_readable(pidfd);
        }
        wait_exited(self.pid);
    }
}

/// Block until the pidfd is readable, which is when its process exits.
#[cfg(target_os = "linux")]
fn wait_readable(pidfd: &std::os::fd::OwnedFd) {
    use std::os::fd::AsRawFd;
    let mut poll = nix::libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: nix::libc::POLLIN,
        revents: 0,
    };
    loop {
        // SAFETY: `poll` is one valid pollfd that outlives the call, whose
        // fd stays open while `pidfd` is borrowed.
        let ret = unsafe { nix::libc::poll(&mut poll, 1, POLL_FOREVER) };
        if ret >= 0 || nix::errno::Errno::last() != nix::errno::Errno::EINTR {
            return;
        }
    }
}

/// Block until our child `pid` exits, leaving it unreaped.
fn wait_exited(pid: u32) {
    use nix::libc;
    loop {
        // SAFETY: siginfo_t is plain data, for which all zeroes is valid.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: `info` is a valid siginfo_t that outlives the call.
        let ret = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if ret == 0 || nix::errno::Errno::last() != nix::errno::Errno::EINTR {
            return;
        }
    }
}

#[cfg(test)]
mod tests;
