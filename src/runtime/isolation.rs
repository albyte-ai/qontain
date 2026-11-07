use crate::spec::{AgentSpec, agent::IsolationType};
use anyhow::Result;

/// The resources an agent's isolation backend is given.
pub enum IsolationBackend {
    MicroVM(MicroVMBackend),
    Container(ContainerBackend),
}

pub struct MicroVMBackend {
    pub memory_mb: u32,
    pub vcpus: u32,
}

pub struct ContainerBackend {
    pub memory_mb: u32,
    pub cpus: f32,
}

impl IsolationBackend {
    pub fn from_spec(spec: &AgentSpec) -> Result<Self> {
        spec.runtime.isolation.validate()?;
        let memory_mb = spec.runtime.resources.memory_mb()?;
        match spec.runtime.isolation {
            IsolationType::MicroVM => Ok(Self::MicroVM(MicroVMBackend {
                memory_mb,
                vcpus: (spec.runtime.resources.cpus.ceil() as u32).max(1),
            })),
            IsolationType::Container => Ok(Self::Container(ContainerBackend {
                memory_mb,
                cpus: spec.runtime.resources.cpus,
            })),
            IsolationType::Wasm => unreachable!("refused by IsolationType::validate"),
        }
    }
}
