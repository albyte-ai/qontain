use crate::spec::{AgentSpec, agent::IsolationType};
use anyhow::Result;

pub enum IsolationBackend {
    MicroVM(MicroVMBackend),
    Container(ContainerBackend),
    Wasm(WasmBackend),
}

pub struct MicroVMBackend {
    pub memory_mb: u32,
    pub vcpus: u32,
    pub kernel_path: String,
}

pub struct ContainerBackend {
    pub runtime: String,
    pub memory_mb: u32,
    pub cpus: f32,
}

pub struct WasmBackend {
    pub engine: String,
}

impl IsolationBackend {
    pub fn from_spec(spec: &AgentSpec) -> Result<Self> {
        match spec.runtime.isolation {
            IsolationType::MicroVM => {
                let memory_mb = parse_memory(&spec.runtime.resources.memory)?;
                Ok(Self::MicroVM(MicroVMBackend {
                    memory_mb,
                    vcpus: (spec.runtime.resources.cpus.ceil() as u32).max(1),
                    kernel_path: default_kernel_path(),
                }))
            }
            IsolationType::Container => {
                let memory_mb = parse_memory(&spec.runtime.resources.memory)?;
                Ok(Self::Container(ContainerBackend {
                    runtime: "runc".to_string(),
                    memory_mb,
                    cpus: spec.runtime.resources.cpus,
                }))
            }
            IsolationType::Wasm => Ok(Self::Wasm(WasmBackend {
                engine: "wasmtime".to_string(),
            })),
        }
    }

    #[cfg(feature = "docker")]
    pub async fn start_container(
        &self,
        name: &str,
        image: &str,
        command: &[String],
        env: &[String],
        ports: &[(u16, u16, &str)],
        volumes: &[(String, String, bool)],
    ) -> Result<String> {
        match self {
            Self::Container(backend) => {
                let docker = qontain_docker::DockerBackend::connect().await?;

                let config = qontain_docker::DockerContainerConfig {
                    name: name.to_string(),
                    image: image.to_string(),
                    command: command.to_vec(),
                    env: env.to_vec(),
                    ports: ports
                        .iter()
                        .map(|(host, container, proto)| qontain_docker::PortMapping {
                            host_port: *host,
                            container_port: *container,
                            protocol: proto.to_string(),
                        })
                        .collect(),
                    volumes: volumes
                        .iter()
                        .map(|(host, container, ro)| qontain_docker::VolumeMount {
                            host_path: host.clone(),
                            container_path: container.clone(),
                            read_only: *ro,
                        })
                        .collect(),
                    memory_bytes: Some((backend.memory_mb as i64) * 1024 * 1024),
                    cpu_quota: Some((backend.cpus * 100_000.0) as i64),
                    network_mode: None,
                    extra_hosts: vec![],
                };

                let container = docker.create_and_start(&config).await?;
                Ok(container.id)
            }
            _ => anyhow::bail!("start_container called on non-Container backend"),
        }
    }
}

pub fn parse_memory(mem_str: &str) -> Result<u32> {
    let mem_str = mem_str.trim().to_lowercase();
    if let Some(val) = mem_str.strip_suffix("g") {
        Ok(val.parse::<u32>()? * 1024)
    } else if let Some(val) = mem_str.strip_suffix("m") {
        Ok(val.parse::<u32>()?)
    } else {
        Ok(mem_str.parse::<u32>()?)
    }
}

fn default_kernel_path() -> String {
    "/usr/share/qontain/vmlinux".to_string()
}
