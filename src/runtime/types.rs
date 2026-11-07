//! What the runtime reports about agents.
//!
//! The `format_*`/`table_*` helpers are presentation and belong to the CLI;
//! they stay here until the CLI takes them over, so `ps` and `inspect` keep
//! working unchanged.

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
    pub network_stats: NetworkStats,
    pub token_usage: TokenUsage,
    pub recent_tool_calls: Vec<ToolCallRecord>,
    pub budget: Option<crate::spec::Budget>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct NetworkStats {
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub active_connections: u32,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TokenUsage {
    pub total_tokens: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_cost: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolCallRecord {
    pub timestamp: String,
    pub tool_name: String,
    pub status: String,
}

impl AgentInstance {
    pub fn ports_display(&self) -> String {
        self.ports
            .iter()
            .map(|p| format!("{}:{}", p.host_port, p.container_port))
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub fn format_table_row(&self) -> String {
        format!(
            "{:<12} {:<20} {:<10} {:<15} {:<20}",
            &self.id[..self.id.len().min(12)],
            self.name,
            self.status,
            self.ports_display(),
            self.image,
        )
    }

    pub fn table_header() -> String {
        format!(
            "{:<12} {:<20} {:<10} {:<15} {:<20}",
            "ID", "NAME", "STATUS", "PORTS", "IMAGE"
        )
    }
}

impl AgentInspectInfo {
    pub fn format_summary(&self) -> String {
        format!(
            "Agent: {}\nID: {}\nImage: {}\nStatus: {}\nStarted: {}",
            self.name, self.id, self.image, self.status, self.started_at
        )
    }

    pub fn format_network(&self) -> String {
        format!(
            "=== Network ===\n  Ports: {:?}\n  Bytes In: {}\n  Bytes Out: {}\n  Connections: {}",
            self.ports,
            self.network_stats.bytes_in,
            self.network_stats.bytes_out,
            self.network_stats.active_connections
        )
    }

    pub fn format_usage(&self) -> String {
        format!(
            "=== Usage ===\n  Tokens Used: {}\n  Cost: ${:.4}\n  Budget Remaining: {}",
            self.token_usage.total_tokens,
            self.token_usage.total_cost,
            self.budget_remaining_display()
        )
    }

    pub fn format_tool_calls(&self) -> String {
        let mut out = String::from("=== Tool Calls ===");
        for call in &self.recent_tool_calls {
            out.push_str(&format!(
                "\n  [{}] {} -> {}",
                call.timestamp, call.tool_name, call.status
            ));
        }
        out
    }

    pub fn budget_remaining_display(&self) -> String {
        let Some(b) = &self.budget else {
            return "unlimited".to_string();
        };
        let mut parts = Vec::new();
        if let Some(max_tokens) = b.max_tokens {
            let remaining = max_tokens.saturating_sub(self.token_usage.total_tokens);
            parts.push(format!("{remaining} tokens"));
        }
        if let Some(max_cost) = b.max_cost_usd {
            let remaining = (max_cost - self.token_usage.total_cost).max(0.0);
            parts.push(format!("${remaining:.4}"));
        }
        if parts.is_empty() {
            "unlimited".to_string()
        } else {
            parts.join(", ")
        }
    }
}
