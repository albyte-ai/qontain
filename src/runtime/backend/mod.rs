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

/// Opt-in to running a `microvm` agent with namespace isolation when this
/// host or build cannot run microVMs.
pub const ALLOW_DOWNGRADE_ENV: &str = "QONTAIN_ALLOW_ISOLATION_DOWNGRADE";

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
        IsolationType::Wasm => unreachable!("refused by IsolationType::validate"),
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
mod tests {
    use super::*;

    const NATIVE_ONLY: Capabilities = Capabilities {
        docker: false,
        vsock_vm: false,
        native: true,
        tsi_vm: false,
    };

    #[test]
    fn a_microvm_is_never_silently_downgraded() {
        let err = choose(&IsolationType::MicroVM, NATIVE_ONLY, false).unwrap_err();
        assert!(err.to_string().contains(ALLOW_DOWNGRADE_ENV), "{err}");
    }

    #[test]
    fn the_downgrade_is_explicit_and_reported() {
        let choice = choose(&IsolationType::MicroVM, NATIVE_ONLY, true).unwrap();
        assert_eq!(choice.backend, Backend::Native { vm: false });
        assert!(choice.downgraded);
    }

    #[test]
    fn microvms_run_where_supported() {
        let tsi = Capabilities {
            tsi_vm: true,
            ..NATIVE_ONLY
        };
        assert_eq!(
            choose(&IsolationType::MicroVM, tsi, false).unwrap(),
            Choice {
                backend: Backend::Native { vm: true },
                downgraded: false
            }
        );
        let vsock = Capabilities {
            vsock_vm: true,
            ..NATIVE_ONLY
        };
        assert_eq!(
            choose(&IsolationType::MicroVM, vsock, false)
                .unwrap()
                .backend,
            Backend::VsockVm
        );
    }

    #[test]
    fn containers_prefer_docker_when_built_in() {
        let docker = Capabilities {
            docker: true,
            ..NATIVE_ONLY
        };
        assert_eq!(
            choose(&IsolationType::Container, docker, false)
                .unwrap()
                .backend,
            Backend::Docker
        );
        assert_eq!(
            choose(&IsolationType::Container, NATIVE_ONLY, false)
                .unwrap()
                .backend,
            Backend::Native { vm: false }
        );
        assert!(choose(&IsolationType::Container, Capabilities::default(), false).is_err());
        assert!(choose(&IsolationType::Wasm, docker, true).is_err());
    }
}
