use anyhow::Result;
use std::collections::HashMap;
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::RwLock;

const MAX_TRAFFIC_LOG_ENTRIES: usize = 10_000;

pub struct PortProxy {
    routes: Arc<RwLock<HashMap<RouteKey, RouteTarget>>>,
    traffic_log: Arc<RwLock<VecDeque<TrafficRecord>>>,
}

#[derive(Debug, Clone, Hash, Eq, PartialEq)]
struct RouteKey {
    source_agent: String,
    dest_port: u16,
}

#[derive(Debug, Clone)]
pub struct RouteTarget {
    pub dest_agent: String,
    pub dest_ip: String,
    pub dest_port: u16,
    pub protocol: String,
}

#[derive(Debug, Clone)]
pub struct TrafficRecord {
    pub timestamp: u64,
    pub source_agent: String,
    pub dest_agent: String,
    pub port: u16,
    pub bytes: u64,
    pub direction: TrafficDirection,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TrafficDirection {
    Inbound,
    Outbound,
}

impl Default for PortProxy {
    fn default() -> Self {
        Self::new()
    }
}

impl PortProxy {
    pub fn new() -> Self {
        Self {
            routes: Arc::new(RwLock::new(HashMap::new())),
            traffic_log: Arc::new(RwLock::new(VecDeque::new())),
        }
    }

    pub async fn add_route(
        &self,
        source_agent: &str,
        dest_agent: &str,
        dest_ip: &str,
        dest_port: u16,
        protocol: &str,
    ) -> Result<()> {
        let key = RouteKey {
            source_agent: source_agent.to_string(),
            dest_port,
        };
        let target = RouteTarget {
            dest_agent: dest_agent.to_string(),
            dest_ip: dest_ip.to_string(),
            dest_port,
            protocol: protocol.to_string(),
        };

        self.routes.write().await.insert(key, target);
        Ok(())
    }

    pub async fn remove_route(&self, source_agent: &str, dest_port: u16) {
        let key = RouteKey {
            source_agent: source_agent.to_string(),
            dest_port,
        };
        self.routes.write().await.remove(&key);
    }

    pub async fn is_allowed(&self, source_agent: &str, dest_port: u16) -> bool {
        let key = RouteKey {
            source_agent: source_agent.to_string(),
            dest_port,
        };
        self.routes.read().await.contains_key(&key)
    }

    pub async fn resolve_route(&self, source_agent: &str, dest_port: u16) -> Option<RouteTarget> {
        let key = RouteKey {
            source_agent: source_agent.to_string(),
            dest_port,
        };
        self.routes.read().await.get(&key).cloned()
    }

    pub async fn record_traffic(&self, record: TrafficRecord) {
        let mut log = self.traffic_log.write().await;
        if log.len() >= MAX_TRAFFIC_LOG_ENTRIES {
            log.pop_front();
        }
        log.push_back(record);
    }

    pub async fn get_traffic_log(&self, agent: Option<&str>) -> Vec<TrafficRecord> {
        let log = self.traffic_log.read().await;
        match agent {
            Some(name) => log
                .iter()
                .filter(|r| r.source_agent == name || r.dest_agent == name)
                .cloned()
                .collect(),
            None => log.iter().cloned().collect(),
        }
    }

    pub async fn route_count(&self) -> usize {
        self.routes.read().await.len()
    }
}
