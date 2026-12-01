//! Fixtures shared by the runtime's integration tests. Include with
//! `#[path = "common/runtime.rs"] mod runtime_fixtures;`.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::sync::{Mutex, MutexGuard};

/// How long a test waits for a condition before failing.
pub const DEADLINE: Duration = Duration::from_secs(10);
/// Names the busybox image the tests run, so CI can pull it from a mirror
/// instead of Docker Hub, whose anonymous pull limit shared runners hit.
pub const BUSYBOX_IMAGE_ENV: &str = "QONTAIN_TEST_BUSYBOX_IMAGE";
const DEFAULT_BUSYBOX_IMAGE: &str = "busybox:latest";

/// The busybox image to run: `QONTAIN_TEST_BUSYBOX_IMAGE`, or Docker Hub's.
pub fn busybox_image() -> String {
    std::env::var(BUSYBOX_IMAGE_ENV)
        .ok()
        .filter(|image| !image.is_empty())
        .unwrap_or_else(|| DEFAULT_BUSYBOX_IMAGE.to_string())
}

/// Record every event at every level, and print none: what a test runs it
/// also logs, as a run with `RUST_LOG` set would.
pub fn trace_everything() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(std::io::sink)
        .try_init();
}

/// Point HOME at a temporary directory, once for the whole test binary (it
/// is process-wide), so nothing a test starts touches the real ~/.qontain;
/// and make sure the mock runtime is off.
pub fn isolated_home() -> &'static Path {
    trace_everything();
    static HOME: OnceLock<PathBuf> = OnceLock::new();
    HOME.get_or_init(|| {
        let home = tempfile::tempdir().unwrap().keep();
        // SAFETY: called before any test reads these, and every later
        // caller gets the same value without writing again.
        unsafe {
            std::env::set_var("HOME", &home);
            std::env::remove_var("QONTAIN_MOCK_RUNTIME");
        }
        home
    })
}

/// Held by every test that sets or depends on process-wide variables, so
/// no two of them run at once.
pub async fn env_lock() -> MutexGuard<'static, ()> {
    ENV_LOCK.lock().await
}

static ENV_LOCK: Mutex<()> = Mutex::const_new(());

/// Set `name` to `value` (or unset it) for as long as the guard lives.
/// Take `env_lock` first.
pub struct EnvVar {
    name: &'static str,
    previous: Option<String>,
}

impl EnvVar {
    pub fn set(name: &'static str, value: Option<&str>) -> Self {
        let previous = std::env::var(name).ok();
        // SAFETY: callers hold `env_lock`, so no other test thread reads
        // or writes the environment meanwhile.
        unsafe {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
        Self { name, previous }
    }
}

impl Drop for EnvVar {
    fn drop(&mut self) {
        // SAFETY: as in `set`.
        unsafe {
            match &self.previous {
                Some(value) => std::env::set_var(self.name, value),
                None => std::env::remove_var(self.name),
            }
        }
    }
}

/// A child that sleeps for `secs` seconds.
pub fn sleeper(secs: &str) -> std::process::Child {
    std::process::Command::new("sleep")
        .arg(secs)
        .spawn()
        .unwrap()
}

/// A name for host-wide resources (docker containers and networks) that no
/// concurrent run of the same test on this host uses.
pub fn unique_name(prefix: &str) -> String {
    format!("{prefix}-{}", std::process::id())
}

/// A free port on 127.0.0.1, released for the caller to bind.
pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
