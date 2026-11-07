//! The live native and microVM sandboxes this process holds, and a reaper
//! per sandbox that records its exit status the moment it exits.
//!
//! Without the reaper an exited agent stays a zombie until someone polls
//! it, and a zombie still answers `kill(pid, 0)`: supervise never noticed
//! that every agent had exited, ps showed it running, and stop waited the
//! full grace period on it.

#![cfg_attr(not(any(native_sandbox, krun_any)), allow(dead_code))]

use anyhow::Result;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use tokio::sync::watch;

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

/// A plain child process (the vsock-only VMM), killed and reaped on drop.
#[cfg(any(krun_any, test))]
pub(crate) struct ChildProcess {
    child: std::process::Child,
    status: Option<i32>,
}

#[cfg(any(krun_any, test))]
impl ChildProcess {
    pub(crate) fn new(child: std::process::Child) -> Self {
        Self {
            child,
            status: None,
        }
    }
}

#[cfg(any(krun_any, test))]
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
            .or_else(|| status.signal().map(|s| 128 + s))
            .unwrap_or(-1);
        self.status = Some(code);
        Ok(Some(code))
    }
}

#[cfg(any(krun_any, test))]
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
            None => Some(-1),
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
            exit.get_or_insert(-1);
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
pub(crate) struct BlockingDrop<T: Send + 'static>(Option<T>);

impl<T: Send + 'static> BlockingDrop<T> {
    pub(crate) fn new(value: T) -> Self {
        Self(Some(value))
    }

    #[cfg_attr(not(krun_any), allow(dead_code))]
    pub(crate) fn get(&self) -> &T {
        self.0.as_ref().expect("taken only by into_inner")
    }

    #[cfg_attr(not(krun_any), allow(dead_code))]
    pub(crate) fn get_mut(&mut self) -> &mut T {
        self.0.as_mut().expect("taken only by into_inner")
    }

    pub(crate) fn into_inner(mut self) -> T {
        self.0.take().expect("taken only by into_inner")
    }
}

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
            let fd = unsafe { nix::libc::syscall(nix::libc::SYS_pidfd_open, pid, 0) };
            let pidfd = (fd >= 0).then(|| unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) });
            Self { pid, pidfd }
        }
        #[cfg(not(target_os = "linux"))]
        Self { pid }
    }

    fn wait(self) {
        #[cfg(target_os = "linux")]
        if let Some(fd) = &self.pidfd {
            use std::os::fd::AsRawFd;
            let mut poll = nix::libc::pollfd {
                fd: fd.as_raw_fd(),
                events: nix::libc::POLLIN,
                revents: 0,
            };
            loop {
                let ret = unsafe { nix::libc::poll(&mut poll, 1, -1) };
                if ret >= 0 || nix::errno::Errno::last() != nix::errno::Errno::EINTR {
                    return;
                }
            }
        }
        use nix::libc;
        loop {
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let ret = unsafe {
                libc::waitid(
                    libc::P_PID,
                    self.pid as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOWAIT,
                )
            };
            if ret == 0 || nix::errno::Errno::last() != nix::errno::Errno::EINTR {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn sleeper(secs: &str) -> ChildProcess {
        ChildProcess::new(
            std::process::Command::new("sleep")
                .arg(secs)
                .spawn()
                .unwrap(),
        )
    }

    #[tokio::test]
    async fn the_reaper_records_the_real_exit_status() {
        let registry = SandboxRegistry::default();
        let child = ChildProcess::new(
            std::process::Command::new("sh")
                .args(["-c", "exit 7"])
                .spawn()
                .unwrap(),
        );
        let entry = registry.insert("id", "name", Sandbox::new(child));
        assert_eq!(entry.wait_exit(Duration::from_secs(5)).await, Some(7));
        // Asking again keeps the real status, not -1.
        assert_eq!(entry.exit_status(), Some(7));
    }

    #[tokio::test]
    async fn an_exited_agent_is_reaped_without_being_polled() {
        let registry = SandboxRegistry::default();
        let entry = registry.insert("id", "name", Sandbox::new(sleeper("30")));
        let pid = entry.pid;
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pid as i32),
            nix::sys::signal::Signal::SIGKILL,
        )
        .unwrap();
        let mut rx = entry.exit.subscribe();
        tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|e| e.is_some()))
            .await
            .expect("reaper never noticed the exit")
            .unwrap();
        assert_eq!(*rx.borrow(), Some(128 + 9));
        #[cfg(target_os = "linux")]
        assert!(
            !std::path::Path::new(&format!("/proc/{pid}")).exists(),
            "left a zombie"
        );
    }

    #[tokio::test]
    async fn entries_are_found_and_taken_by_id_or_name() {
        let registry = SandboxRegistry::default();
        registry.insert("id-1", "worker", Sandbox::new(sleeper("30")));
        assert_eq!(registry.get("worker").unwrap().id, "id-1");
        let entry = registry.take("worker").unwrap();
        assert!(registry.get("id-1").is_none());
        assert!(entry.signal(nix::sys::signal::Signal::SIGKILL));
        assert!(entry.wait_exit(Duration::from_secs(5)).await.is_some());
        assert!(
            !entry.signal(nix::sys::signal::Signal::SIGKILL),
            "signalled an exited agent"
        );
        drop(entry.take_sandbox());
    }

    #[test]
    fn resources_are_released_after_the_process() {
        struct Marker(Arc<Mutex<Vec<&'static str>>>, &'static str);
        impl Drop for Marker {
            fn drop(&mut self) {
                self.0.lock().unwrap().push(self.1);
            }
        }
        struct Proc {
            _marker: Marker,
        }
        impl SandboxProcess for Proc {
            fn pid(&self) -> u32 {
                0
            }
            fn try_wait(&mut self) -> Result<Option<i32>> {
                Ok(Some(0))
            }
        }
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sandbox = Sandbox::new(Proc {
            _marker: Marker(log.clone(), "process"),
        });
        sandbox.hold(Marker(log.clone(), "ports"));
        sandbox.hold(Marker(log.clone(), "rootfs"));
        drop(sandbox);
        assert_eq!(*log.lock().unwrap(), ["process", "ports", "rootfs"]);
    }
}
