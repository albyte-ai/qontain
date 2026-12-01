use super::*;
use nix::sys::signal::Signal;
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(5);
const SHORT: Duration = Duration::from_millis(50);

fn sleeper() -> ChildProcess {
    crate::runtime::testing::trace_everything();
    ChildProcess::new(
        std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap(),
    )
}

fn exiting_with(code: u8) -> ChildProcess {
    crate::runtime::testing::trace_everything();
    ChildProcess::new(
        std::process::Command::new("sh")
            .args(["-c", &format!("exit {code}")])
            .spawn()
            .unwrap(),
    )
}

fn kill(pid: u32) {
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as i32), Signal::SIGKILL).unwrap();
}

/// A process whose `try_wait` always fails.
struct Unwaitable;

impl SandboxProcess for Unwaitable {
    fn pid(&self) -> u32 {
        std::process::id()
    }

    fn try_wait(&mut self) -> Result<Option<i32>> {
        anyhow::bail!("cannot wait")
    }
}

#[tokio::test]
async fn the_reaper_records_the_real_exit_status() {
    let registry = SandboxRegistry::default();
    let entry = registry.insert("id", "name", Sandbox::new(exiting_with(7)));
    assert_eq!(entry.wait_exit(DEADLINE).await, Some(7));
    assert_eq!(entry.exit_status(), Some(7), "asking again keeps it");
}

#[tokio::test]
async fn an_exited_agent_is_reaped_without_being_polled() {
    let registry = SandboxRegistry::default();
    let entry = registry.insert("id", "name", Sandbox::new(sleeper()));
    let pid = entry.pid;
    kill(pid);
    let mut rx = entry.exit.subscribe();
    tokio::time::timeout(DEADLINE, rx.wait_for(|e| e.is_some()))
        .await
        .expect("the reaper never noticed the exit")
        .unwrap();
    assert_eq!(*rx.borrow(), Some(128 + libc::SIGKILL));
    #[cfg(target_os = "linux")]
    assert!(
        !std::path::Path::new(&format!("/proc/{pid}")).exists(),
        "left a zombie"
    );
}

#[tokio::test]
async fn waiting_on_a_running_agent_gives_up_after_the_timeout() {
    let registry = SandboxRegistry::default();
    let entry = registry.insert("id", "name", Sandbox::new(sleeper()));
    assert_eq!(entry.wait_exit(SHORT).await, None);
    assert_eq!(entry.exit_status(), None);
    drop(entry.take_sandbox());
}

#[tokio::test]
async fn entries_are_found_and_taken_by_id_or_name() {
    let registry = SandboxRegistry::default();
    registry.insert("id-1", "worker", Sandbox::new(sleeper()));
    assert_eq!(registry.get("worker").unwrap().id, "id-1");
    assert_eq!(registry.get("id-1").unwrap().name, "worker");
    assert!(registry.get("other").is_none());
    assert!(registry.take("other").is_none());
    let entry = registry.take("worker").unwrap();
    assert!(registry.get("id-1").is_none());
    registry.insert("id-2", "second", Sandbox::new(sleeper()));
    assert_eq!(registry.take("id-2").unwrap().name, "second");

    assert!(entry.signal(Signal::SIGKILL));
    assert!(entry.wait_exit(DEADLINE).await.is_some());
    assert!(!entry.signal(Signal::SIGKILL), "signalled an exited agent");
}

#[tokio::test]
async fn a_taken_sandbox_counts_as_exited_and_is_never_signalled() {
    let registry = SandboxRegistry::default();
    let entry = registry.insert("id", "name", Sandbox::new(sleeper()));
    let sandbox = entry.take_sandbox().expect("held until taken");
    assert!(entry.take_sandbox().is_none(), "taken once");
    assert_eq!(entry.exit_status(), Some(-1));
    assert_eq!(entry.poll(), Some(-1));
    assert!(!entry.signal(Signal::SIGTERM));
    release(sandbox).await;
}

#[tokio::test]
async fn a_process_that_cannot_be_waited_on_is_neither_exited_nor_signalled() {
    let registry = SandboxRegistry::default();
    let entry = registry.insert("id", "name", Sandbox::new(Unwaitable));
    assert_eq!(entry.exit_status(), None);
    assert!(!entry.signal(Signal::SIGCONT));
    entry.take_sandbox();
}

#[test]
fn releasing_a_sandbox_kills_its_process_and_then_its_resources() {
    struct Marker(Arc<Mutex<Vec<&'static str>>>, &'static str);
    impl Drop for Marker {
        fn drop(&mut self) {
            self.0.lock().unwrap().push(self.1);
        }
    }
    struct Exited {
        _marker: Marker,
    }
    impl SandboxProcess for Exited {
        fn pid(&self) -> u32 {
            0
        }
        fn try_wait(&mut self) -> Result<Option<i32>> {
            Ok(Some(0))
        }
    }
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut sandbox = Sandbox::new(Exited {
        _marker: Marker(log.clone(), "process"),
    });
    sandbox.hold(Marker(log.clone(), "ports"));
    sandbox.hold(Marker(log.clone(), "rootfs"));
    drop(sandbox);
    assert_eq!(*log.lock().unwrap(), ["process", "ports", "rootfs"]);
}

#[test]
fn a_dropped_child_is_killed_and_reaped() {
    let child = sleeper();
    let pid = child.pid();
    drop(child);
    #[cfg(target_os = "linux")]
    assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
    let _ = pid;
}

#[test]
fn without_a_pidfd_the_watcher_waits_for_the_child_itself() {
    let mut child = exiting_with(3);
    ExitWatcher {
        pid: child.pid(),
        #[cfg(target_os = "linux")]
        pidfd: None,
    }
    .wait();
    assert_eq!(
        child.try_wait().unwrap(),
        Some(3),
        "waited without reaping it"
    );
}

#[tokio::test]
async fn waiting_for_an_exit_without_a_timeout_ends_with_its_status() {
    let registry = SandboxRegistry::default();
    let exiting = registry.insert("exiting", "exiting", Sandbox::new(exiting_with(4)));
    assert_eq!(
        tokio::time::timeout(DEADLINE, exiting.exited())
            .await
            .unwrap(),
        Some(4)
    );
    let released = registry.insert("released", "released", Sandbox::new(sleeper()));
    drop(released.take_sandbox());
    assert_eq!(released.exited().await, Some(UNKNOWN_EXIT));
}
