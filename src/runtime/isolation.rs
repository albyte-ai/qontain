use crate::spec::{AgentSpec, agent::IsolationType};
use anyhow::Result;

/// The resources an agent's isolation backend is given.
pub enum IsolationBackend {
    MicroVM(MicroVMBackend),
    Container(ContainerBackend),
    Wasm,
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
        match spec.runtime.isolation {
            IsolationType::MicroVM => Ok(Self::MicroVM(MicroVMBackend {
                memory_mb: parse_memory(&spec.runtime.resources.memory)?,
                vcpus: (spec.runtime.resources.cpus.ceil() as u32).max(1),
            })),
            IsolationType::Container => Ok(Self::Container(ContainerBackend {
                memory_mb: parse_memory(&spec.runtime.resources.memory)?,
                cpus: spec.runtime.resources.cpus,
            })),
            IsolationType::Wasm => Ok(Self::Wasm),
        }
    }
}

/// A memory size in MiB: `512m`, `2g`, or a bare number of MiB. Zero and
/// sizes that do not fit in a u32 of MiB are rejected rather than wrapped.
pub fn parse_memory(mem_str: &str) -> Result<u32> {
    let mem_str = mem_str.trim().to_lowercase();
    let (digits, multiplier) = if let Some(val) = mem_str.strip_suffix('g') {
        (val, 1024u64)
    } else if let Some(val) = mem_str.strip_suffix('m') {
        (val, 1)
    } else {
        (mem_str.as_str(), 1)
    };
    let value: u64 = digits
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid memory size '{mem_str}': {e}"))?;
    let mib = value
        .checked_mul(multiplier)
        .and_then(|mib| u32::try_from(mib).ok())
        .ok_or_else(|| anyhow::anyhow!("memory size '{mem_str}' is too large"))?;
    anyhow::ensure!(mib > 0, "memory size '{mem_str}' must be greater than zero");
    Ok(mib)
}
