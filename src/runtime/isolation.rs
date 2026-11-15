//! The resources an agent's isolation gives it.

use crate::spec::{AgentSpec, agent::IsolationType};
use anyhow::Result;

/// The resources an agent's isolation backend is given.
pub enum IsolationBackend {
    MicroVM(MicroVMBackend),
    Container(ContainerBackend),
}

/// A microVM's memory and whole vCPUs.
pub struct MicroVMBackend {
    pub memory_mb: u32,
    pub vcpus: u32,
}

/// A container's memory and (fractional) CPUs.
pub struct ContainerBackend {
    pub memory_mb: u32,
    pub cpus: f32,
}

impl IsolationBackend {
    /// The resources `spec` asks for: a microVM gets its CPUs rounded up to
    /// whole vCPUs, at least one. Fails for an isolation that is not
    /// supported and for an invalid memory size.
    pub fn from_spec(spec: &AgentSpec) -> Result<Self> {
        let resources = &spec.runtime.resources;
        match spec.runtime.isolation {
            IsolationType::MicroVM => Ok(Self::MicroVM(MicroVMBackend {
                memory_mb: resources.memory_mb()?,
                vcpus: (resources.cpus.ceil() as u32).max(1),
            })),
            IsolationType::Container => Ok(Self::Container(ContainerBackend {
                memory_mb: resources.memory_mb()?,
                cpus: resources.cpus,
            })),
            IsolationType::Wasm => Err(spec
                .runtime
                .isolation
                .validate()
                .expect_err("validate refuses wasm")),
        }
    }
}
