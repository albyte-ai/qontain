use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Hidden CLI argument that turns the qontain binary into the per-agent VMM.
pub const EXEC_SUBCOMMAND: &str = "__krun-exec";
const LAUNCH_ENV: &str = "QONTAIN_KRUN_LAUNCH";

pub use super::backend::vsock_plan::{
    BROKER_GUEST_URL, BROKER_VSOCK_PORT, GUEST_HELPER_PATH, PUBLISH_VSOCK_BASE, attribution_addr,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmLaunch {
    pub vcpus: u8,
    pub memory_mb: u32,
    pub root_path: String,
    pub workdir: String,
    pub exec_path: String,
    pub args: Vec<String>,
    pub env: Vec<String>,
    /// Guest ports to expose inside the sandbox's network namespace. The
    /// sandbox's own port forwarding maps host ports onto these.
    pub ports: Vec<u16>,
    pub volumes: Vec<String>,
    /// Set for vsock-only VMs: no network device, only these vsock ports.
    #[serde(default)]
    pub vsock_ports: Option<Vec<VsockMapping>>,
    /// (virtio-fs tag, host directory) pairs the guest mounts itself.
    #[serde(default)]
    pub shares: Vec<(String, String)>,
    /// macOS: confine the VMM with a sandbox profile (off with QONTAIN_MACOS_SANDBOX=0).
    #[serde(default)]
    pub sandbox: bool,
    /// Directories the sandboxed VMM may write: the agent's run directory
    /// (holding its own root filesystem) and its read-write volumes.
    #[serde(default)]
    pub writable: Vec<String>,
}

/// Whether to confine macOS VMMs: yes unless `QONTAIN_MACOS_SANDBOX=0`.
pub fn sandbox_requested() -> bool {
    cfg!(target_os = "macos") && sandbox_setting(std::env::var("QONTAIN_MACOS_SANDBOX").ok())
}

fn sandbox_setting(value: Option<String>) -> bool {
    value.as_deref() != Some("0")
}

/// The sandbox profile for a VMM that may write only `writable`: no IP
/// networking (the VMM talks to the host over Unix sockets), no new
/// programs, no writes elsewhere. Everything else is left alone so that
/// Hypervisor.framework and libkrun keep working.
pub fn sandbox_profile(writable: &[String]) -> String {
    let quote = |path: &str| path.replace('\\', "\\\\").replace('"', "\\\"");
    let paths: String = writable
        .iter()
        .map(|p| format!(" (subpath \"{}\")", quote(p)))
        .collect();
    format!(
        "(version 1)\n(allow default)\n\
         (deny network-outbound (remote ip))\n\
         (deny network-inbound (local ip))\n\
         (deny network-bind (local ip))\n\
         (deny process-exec)\n\
         (deny file-write*)\n\
         (allow file-write*{paths} (literal \"/dev/null\") (regex #\"^/dev/tty\"))\n"
    )
}

#[cfg(target_os = "macos")]
fn apply_sandbox(writable: &[String]) -> Result<()> {
    unsafe extern "C" {
        fn sandbox_init(
            profile: *const std::ffi::c_char,
            flags: u64,
            errorbuf: *mut *mut std::ffi::c_char,
        ) -> std::ffi::c_int;
    }
    let profile = std::ffi::CString::new(sandbox_profile(writable))?;
    let mut error: *mut std::ffi::c_char = std::ptr::null_mut();
    let ret = unsafe { sandbox_init(profile.as_ptr(), 0, &mut error) };
    if ret != 0 {
        let message = if error.is_null() {
            "unknown error".to_string()
        } else {
            unsafe { std::ffi::CStr::from_ptr(error) }
                .to_string_lossy()
                .into_owned()
        };
        anyhow::bail!("cannot sandbox the VMM: {message}");
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VsockMapping {
    pub port: u32,
    pub host_socket: String,
    pub host_connects: bool,
}

#[cfg(target_os = "linux")]
pub fn microvm_supported() -> bool {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .is_ok()
}

/// libkrun reports a missing Hypervisor.framework entitlement itself.
#[cfg(target_os = "macos")]
pub fn microvm_supported() -> bool {
    true
}

/// macOS has no namespace sandbox, so its VMs are vsock-only. Linux uses
/// vsock-only VMs when asked to, which is how the macOS path is tested.
pub fn uses_vsock_network() -> bool {
    cfg!(target_os = "macos")
        || std::env::var("QONTAIN_MICROVM_NETWORK").is_ok_and(|v| v == "vsock")
}

/// The `qontain-guest` binary for this host's architecture: QONTAIN_GUEST,
/// else next to the qontain binary.
pub fn guest_helper() -> Result<PathBuf> {
    if let Ok(path) = std::env::var("QONTAIN_GUEST") {
        return Ok(PathBuf::from(path));
    }
    let exe = std::env::current_exe().context("cannot locate the qontain binary")?;
    let helper = exe.with_file_name("qontain-guest");
    anyhow::ensure!(
        helper.exists(),
        "qontain-guest not found next to {} (set QONTAIN_GUEST)",
        exe.display()
    );
    Ok(helper)
}

impl VmLaunch {
    fn encoded_env(&self) -> Result<Vec<(String, String)>> {
        let mut env = vec![(LAUNCH_ENV.to_string(), serde_json::to_string(self)?)];
        if let Ok(filter) = std::env::var("RUST_LOG") {
            env.push(("RUST_LOG".to_string(), filter));
        }
        Ok(env)
    }

    /// The launch config travels in the environment rather than argv, so
    /// the agent's env (API keys) is not visible to other users via `ps`.
    #[cfg(krun_sandbox)]
    pub fn into_vmm(self) -> Result<qontain_native::VmmLaunch> {
        let program = std::env::current_exe()
            .context("cannot locate the qontain binary to run as VMM")?
            .to_string_lossy()
            .into_owned();
        let env = self
            .encoded_env()?
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        Ok(qontain_native::VmmLaunch {
            program,
            args: vec![EXEC_SUBCOMMAND.to_string()],
            env,
        })
    }

    /// The VMM as a plain child process: the vsock-only VM on macOS. On
    /// Linux every VMM runs in the native sandbox, through `into_vmm`.
    pub fn command(&self) -> Result<std::process::Command> {
        let mut command = std::process::Command::new(
            std::env::current_exe().context("cannot locate the qontain binary to run as VMM")?,
        );
        command.arg(EXEC_SUBCOMMAND).env_clear();
        for (k, v) in self.encoded_env()? {
            command.env(k, v);
        }
        #[cfg(target_os = "macos")]
        command.env("DYLD_FALLBACK_LIBRARY_PATH", dyld_fallback_path());
        Ok(command)
    }
}

/// libkrun loads libkrunfw by file name alone, and dyld's default fallback
/// path does not include Homebrew's lib directory.
#[cfg(target_os = "macos")]
fn dyld_fallback_path() -> String {
    let mut dirs: Vec<String> = std::env::var("DYLD_FALLBACK_LIBRARY_PATH")
        .map(|v| v.split(':').map(String::from).collect())
        .unwrap_or_default();
    if let Ok(prefix) = std::env::var("HOMEBREW_PREFIX") {
        dirs.push(format!("{prefix}/lib"));
    }
    for dir in ["/opt/homebrew/lib", "/usr/local/lib", "/usr/lib"] {
        dirs.push(dir.to_string());
    }
    let mut seen = std::collections::HashSet::new();
    dirs.retain(|d| !d.is_empty() && seen.insert(d.clone()));
    dirs.join(":")
}

/// Entry point of `qontain __krun-exec`. Boots the guest and only returns on
/// failure; on success libkrun exits the process with the guest's status.
pub fn exec_from_env() -> Result<()> {
    let raw = std::env::var(LAUNCH_ENV).with_context(|| format!("{LAUNCH_ENV} is not set"))?;
    let launch: VmLaunch = serde_json::from_str(&raw).context("invalid microVM launch config")?;

    let network = match &launch.vsock_ports {
        None => qontain_krun::Network::Tsi,
        Some(ports) => qontain_krun::Network::VsockOnly(
            ports
                .iter()
                .map(|p| qontain_krun::VsockPort {
                    port: p.port,
                    host_socket: p.host_socket.clone(),
                    host_connects: p.host_connects,
                })
                .collect(),
        ),
    };
    let config = qontain_krun::MicroVMConfig {
        vcpus: launch.vcpus,
        memory_mb: launch.memory_mb,
        root_path: launch.root_path,
        workdir: launch.workdir,
        exec_path: launch.exec_path,
        args: launch.args,
        env: launch.env,
        port_map: launch
            .ports
            .iter()
            .map(|&port| qontain_krun::PortMap {
                host_port: port,
                guest_port: port,
            })
            .collect(),
        volumes: launch.volumes,
        network,
        shares: launch.shares,
    };
    let vm = qontain_krun::MicroVM::configure(&config)?;
    install_stop_handlers(&vm);
    #[cfg(target_os = "macos")]
    if launch.sandbox {
        apply_sandbox(&launch.writable)?;
    }
    #[cfg(krun_sandbox)]
    qontain_native::seccomp::apply_vmm_seccomp_filter()?;
    vm.run()
}

#[cfg(target_os = "macos")]
static SHUTDOWN_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// macOS: ask the guest to shut down in order through libkrun's shutdown
/// eventfd. Linux has no such device, so the VM ends at once instead.
extern "C" fn on_stop_signal(signal: nix::libc::c_int) {
    #[cfg(target_os = "macos")]
    {
        let fd = SHUTDOWN_FD.load(std::sync::atomic::Ordering::Relaxed);
        if fd >= 0 {
            let one: u64 = 1;
            unsafe { nix::libc::write(fd, (&one as *const u64).cast(), 8) };
            return;
        }
    }
    unsafe { nix::libc::_exit(128 + signal) }
}

/// The VMM may be PID 1 of a PID namespace, which ignores signals it has no
/// handler for, so stop signals always get one.
fn install_stop_handlers(_vm: &qontain_krun::MicroVM) {
    #[cfg(target_os = "macos")]
    if let Ok(fd) = _vm.shutdown_eventfd() {
        SHUTDOWN_FD.store(fd, std::sync::atomic::Ordering::Relaxed);
    }
    use nix::sys::signal::{SigHandler, Signal, signal};
    for sig in [Signal::SIGTERM, Signal::SIGINT, Signal::SIGHUP] {
        unsafe {
            let _ = signal(sig, SigHandler::Handler(on_stop_signal));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_macos_vmm_sandbox_is_on_unless_set_to_0() {
        assert!(sandbox_setting(None));
        assert!(sandbox_setting(Some("1".into())));
        assert!(sandbox_setting(Some(String::new())));
        assert!(!sandbox_setting(Some("0".into())));
    }

    #[test]
    fn the_sandbox_profile_confines_writes_and_networking() {
        let profile = sandbox_profile(&["/tmp/root fs".into(), "/Users/a/\"q\"".into()]);
        assert!(profile.starts_with("(version 1)\n(allow default)\n"));
        assert!(profile.contains("(deny network-outbound (remote ip))"));
        assert!(profile.contains("(deny process-exec)"));
        assert!(profile.contains("(deny file-write*)"));
        assert!(profile.contains("(subpath \"/tmp/root fs\")"));
        assert!(
            profile.contains(r#"(subpath "/Users/a/\"q\"")"#),
            "{profile}"
        );
    }
}
