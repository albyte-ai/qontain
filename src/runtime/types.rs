//! What the runtime reports about agents. Presenting it is the CLI's job.

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct AgentInstance {
    pub id: String,
    pub name: String,
    pub image: String,
    pub status: String,
    pub ports: Vec<PortInfo>,
    pub started_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PortInfo {
    pub host_port: u16,
    pub container_port: u16,
    pub protocol: String,
}

impl PortInfo {
    pub fn tcp((host_port, container_port): (u16, u16)) -> Self {
        Self {
            host_port,
            container_port,
            protocol: "tcp".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentInspectInfo {
    pub id: String,
    pub name: String,
    pub image: String,
    pub status: String,
    pub started_at: String,
    pub ports: Vec<PortInfo>,
    /// The budget the agent was started with, if it has one on record.
    pub budget: Option<crate::spec::Budget>,
}
