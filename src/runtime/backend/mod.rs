//! The isolation backends and the choice between them.

#[cfg(feature = "docker")]
pub(crate) mod docker;
#[cfg(native_sandbox)]
pub(crate) mod native;
#[cfg(any(krun_any, test))]
pub mod vsock_plan;
#[cfg(krun_any)]
pub(crate) mod vsock_vm;

use crate::spec::agent::IsolationType;
use anyhow::Result;

/// Guest RAM is allocated inside the sandbox's cgroup, so the cgroup needs
/// headroom for the VMM's own threads and virtio buffers on top of it.
#[cfg(native_sandbox)]
pub(crate) const VMM_MEMORY_OVERHEAD_MB: u32 = 256;

#[cfg(native_sandbox)]
const BYTES_PER_MIB: u64 = 1024 * 1024;

/// A sandbox's CPU limit is in thousandths of a CPU.
#[cfg(native_sandbox)]
pub(crate) const MILLICORES_PER_CPU: u32 = 1000;

/// The memory a sandbox's cgroup allows: the agent's, plus the VMM's own
/// overhead when it holds one.
#[cfg(native_sandbox)]
pub(crate) fn sandbox_memory_bytes(memory_mb: u32, holds_vmm: bool) -> u64 {
    let overhead_mb = if holds_vmm { VMM_MEMORY_OVERHEAD_MB } else { 0 };
    (u64::from(memory_mb) + u64::from(overhead_mb)) * BYTES_PER_MIB
}

/// Opt-in to running a `microvm` agent with namespace isolation when this
/// host or build cannot run microVMs.
pub const ALLOW_DOWNGRADE_ENV: &str = "QONTAIN_ALLOW_ISOLATION_DOWNGRADE";

/// An agent's working directory when its spec names none.
#[cfg_attr(not(any(native_sandbox, krun_any)), allow(dead_code))]
pub(crate) const DEFAULT_WORKDIR: &str = "/";

/// How a started agent's isolation is recorded in its state.
pub(crate) const RECORDED_DOCKER: &str = "docker";
pub(crate) const RECORDED_NATIVE: &str = "native";
pub(crate) const RECORDED_MICROVM: &str = "microvm";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Backend {
    Docker,
    /// A vsock-only microVM: on Linux its VMM is in a network-less native
    /// sandbox, on macOS a plain child process.
    VsockVm,
    /// The native namespace sandbox; `vm` boots a TSI microVM inside it.
    Native {
        vm: bool,
    },
}

/// What this build and host can run.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Capabilities {
    pub docker: bool,
    pub vsock_vm: bool,
    pub native: bool,
    pub tsi_vm: bool,
}

impl Capabilities {
    pub(crate) fn current() -> Self {
        Self {
            docker: cfg!(feature = "docker"),
            vsock_vm: vsock_vm_selected(),
            native: cfg!(native_sandbox),
            tsi_vm: tsi_vm_ready(),
        }
    }
}

#[cfg(krun_any)]
fn vsock_vm_selected() -> bool {
    crate::runtime::microvm::uses_vsock_network()
}

#[cfg(not(krun_any))]
fn vsock_vm_selected() -> bool {
    false
}

#[cfg(krun_sandbox)]
fn tsi_vm_ready() -> bool {
    crate::runtime::microvm::microvm_supported()
}

#[cfg(not(krun_sandbox))]
fn tsi_vm_ready() -> bool {
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Choice {
    pub backend: Backend,
    /// A microVM was asked for and namespace isolation is used instead.
    pub downgraded: bool,
}

/// Pick the backend for `isolation`. A microVM request never silently
/// becomes a weaker sandbox: without microVM support it fails unless the
/// downgrade is explicitly allowed.
pub(crate) fn choose(
    isolation: &IsolationType,
    caps: Capabilities,
    allow_downgrade: bool,
) -> Result<Choice> {
    let chosen = |backend| {
        Ok(Choice {
            backend,
            downgraded: false,
        })
    };
    isolation.validate()?;
    match isolation {
        IsolationType::Container if caps.docker => chosen(Backend::Docker),
        IsolationType::Container if caps.native => chosen(Backend::Native { vm: false }),
        IsolationType::MicroVM if caps.vsock_vm => chosen(Backend::VsockVm),
        IsolationType::MicroVM if caps.native && caps.tsi_vm => {
            chosen(Backend::Native { vm: true })
        }
        IsolationType::MicroVM if caps.native && allow_downgrade => Ok(Choice {
            backend: Backend::Native { vm: false },
            downgraded: true,
        }),
        IsolationType::MicroVM if caps.native => anyhow::bail!(
            "isolation: microvm is not available here (needs the krun feature and /dev/kvm); \
             refusing to run with weaker namespace isolation. Set {ALLOW_DOWNGRADE_ENV}=1 to \
             allow that"
        ),
        _ => anyhow::bail!(
            "this build has no backend for isolation {isolation:?}: native and microVM need \
             Linux, and on macOS qontain runs agents with `--features docker`"
        ),
    }
}

/// What `start_agent` would refuse about `spec` on this host, checked
/// before anything starts: the backend choice, and for a vsock microVM its
/// volumes (directories only).
pub(crate) fn preflight(spec: &crate::spec::agent::AgentSpec) -> Result<()> {
    let choice = choose(
        &spec.runtime.isolation,
        Capabilities::current(),
        downgrade_allowed(),
    )?;
    #[cfg(krun_any)]
    if choice.backend == Backend::VsockVm {
        for volume in &spec.volumes {
            let mount = crate::spec::agent::VolumeMount::parse(volume)?;
            vsock_plan::check_shareable(&mount.host, &mount.container)?;
        }
    }
    #[cfg(not(krun_any))]
    let _ = choice;
    Ok(())
}

pub(crate) fn downgrade_allowed() -> bool {
    std::env::var(ALLOW_DOWNGRADE_ENV).is_ok_and(|v| v == "1")
}

#[cfg(test)]
mod tests;
