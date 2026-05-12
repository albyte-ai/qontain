use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Port {
    pub number: u16,
    pub protocol: String,
    pub label: Option<String>,
}

pub trait PortHandler: Send + Sync {
    fn on_message(&self, source: &str, payload: &[u8]) -> Vec<u8>;
    fn port(&self) -> &Port;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortMessage {
    pub source_agent: String,
    pub dest_port: u16,
    pub payload: Vec<u8>,
    pub timestamp: u64,
}
