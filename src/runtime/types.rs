//! What the runtime reports about agents. Presenting it is the CLI's job.

use serde::Serialize;

/// Published ports are TCP.
const TCP: &str = "tcp";

/// An agent as `qontain ps` lists it.
#[derive(Debug, Clone, Serialize)]
pub struct AgentInstance {
    pub id: String,
    pub name: String,
    pub image: String,
    pub status: String,
    pub ports: Vec<PortInfo>,
    pub started_at: String,
}

/// A port published on the host and the agent port it reaches.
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
            protocol: TCP.to_string(),
        }
    }
}

/// An agent as `qontain inspect` shows it.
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
    /// What the agent was granted, if it is on record.
    pub grants: Option<crate::state::AgentGrants>,
}
