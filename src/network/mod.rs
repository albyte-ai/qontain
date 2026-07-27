pub mod broker;
pub mod firewall;
pub mod metering;
pub mod metrics;
pub mod proxy;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentNetwork {
    pub name: String,
    pub subnet: String,
    pub agents: Vec<AgentEndpoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentEndpoint {
    pub agent_name: String,
    pub ip: String,
    pub exposed_ports: Vec<ExposedPort>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExposedPort {
    pub port: u16,
    pub protocol: String,
    pub label: Option<String>,
}

const MAX_AGENTS_PER_NETWORK: usize = 253;

pub struct NetworkManager {
    networks: Vec<AgentNetwork>,
}

impl Default for NetworkManager {
    fn default() -> Self {
        Self::new()
    }
}

impl NetworkManager {
    pub fn new() -> Self {
        Self {
            networks: Vec::new(),
        }
    }

    pub fn create_network(&mut self, name: &str, subnet: &str) -> &AgentNetwork {
        let network = AgentNetwork {
            name: name.to_string(),
            subnet: subnet.to_string(),
            agents: Vec::new(),
        };
        self.networks.push(network);
        &self.networks[self.networks.len() - 1]
    }

    pub fn get_network(&self, name: &str) -> Option<&AgentNetwork> {
        self.networks.iter().find(|n| n.name == name)
    }

    pub fn connect_agent(
        &mut self,
        network_name: &str,
        agent_name: &str,
        ports: Vec<ExposedPort>,
    ) -> anyhow::Result<String> {
        let network = self
            .networks
            .iter_mut()
            .find(|n| n.name == network_name)
            .ok_or_else(|| anyhow::anyhow!("Network '{}' not found", network_name))?;

        if network.agents.len() >= MAX_AGENTS_PER_NETWORK {
            anyhow::bail!(
                "Network '{}' has reached maximum capacity ({} agents)",
                network_name,
                MAX_AGENTS_PER_NETWORK
            );
        }

        let index = network.agents.len();
        let third_octet = index / 253;
        let fourth_octet = (index % 253) + 2; // .2 through .254
        let ip = format!("10.42.{}.{}", third_octet, fourth_octet);

        network.agents.push(AgentEndpoint {
            agent_name: agent_name.to_string(),
            ip: ip.clone(),
            exposed_ports: ports,
        });

        Ok(ip)
    }
}
