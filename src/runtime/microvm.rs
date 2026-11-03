use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// Hidden CLI argument that turns the qontain binary into the per-agent VMM.
pub const EXEC_SUBCOMMAND: &str = "__krun-exec";
const LAUNCH_ENV: &str = "QONTAIN_KRUN_LAUNCH";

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
}

pub fn kvm_available() -> bool {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .is_ok()
}

impl VmLaunch {
    /// The launch config travels in the environment rather than argv, so
    /// the agent's env (API keys) is not visible to other users via `ps`.
    pub fn into_vmm(self) -> Result<qontain_native::VmmLaunch> {
        let program = std::env::current_exe()
            .context("cannot locate the qontain binary to run as VMM")?
            .to_string_lossy()
            .into_owned();
        let mut env = vec![format!("{LAUNCH_ENV}={}", serde_json::to_string(&self)?)];
        if let Ok(filter) = std::env::var("RUST_LOG") {
            env.push(format!("RUST_LOG={filter}"));
        }
        Ok(qontain_native::VmmLaunch {
            program,
            args: vec![EXEC_SUBCOMMAND.to_string()],
            env,
        })
    }
}

/// Entry point of `qontain __krun-exec`. Boots the guest and only returns on
/// failure; on success libkrun exits the process with the guest's status.
pub fn exec_from_env() -> Result<()> {
    let raw = std::env::var(LAUNCH_ENV).with_context(|| format!("{LAUNCH_ENV} is not set"))?;
    let launch: VmLaunch = serde_json::from_str(&raw).context("invalid microVM launch config")?;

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
    };
    exit_on_stop_signals();
    let vm = qontain_krun::MicroVM::configure(&config)?;
    qontain_native::seccomp::apply_vmm_seccomp_filter()?;
    vm.start(&config)
}

extern "C" fn exit_with_signal(signal: nix::libc::c_int) {
    unsafe { nix::libc::_exit(128 + signal) }
}

/// The VMM is PID 1 of the agent's PID namespace, which ignores any signal
/// it has no handler for. libkrun's orderly guest shutdown is macOS-only, so
/// a stop signal ends the VM immediately rather than being dropped.
fn exit_on_stop_signals() {
    use nix::sys::signal::{SigHandler, Signal, signal};
    for sig in [Signal::SIGTERM, Signal::SIGINT, Signal::SIGHUP] {
        unsafe {
            let _ = signal(sig, SigHandler::Handler(exit_with_signal));
        }
    }
}
