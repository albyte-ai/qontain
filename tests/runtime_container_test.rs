//! The report types' presentation helpers (`ps` and `inspect` output).

use qontain::runtime::container::{
    AgentInspectInfo, AgentInstance, NetworkStats, PortInfo, TokenUsage, ToolCallRecord,
};
use qontain::spec::{Budget, BudgetAction};

#[test]
fn ports_display_empty() {
    let instance = AgentInstance {
        id: "abc123".into(),
        name: "test".into(),
        image: "img:v1".into(),
        status: "running".into(),
        ports: vec![],
        started_at: "2026-01-01".into(),
    };
    assert_eq!(instance.ports_display(), "");
}

#[test]
fn ports_display_single() {
    let instance = AgentInstance {
        id: "abc123".into(),
        name: "test".into(),
        image: "img:v1".into(),
        status: "running".into(),
        ports: vec![PortInfo {
            host_port: 8080,
            container_port: 80,
            protocol: "http".into(),
        }],
        started_at: "2026-01-01".into(),
    };
    assert_eq!(instance.ports_display(), "8080:80");
}

#[test]
fn ports_display_multiple() {
    let instance = AgentInstance {
        id: "abc123".into(),
        name: "test".into(),
        image: "img:v1".into(),
        status: "running".into(),
        ports: vec![
            PortInfo {
                host_port: 8080,
                container_port: 80,
                protocol: "http".into(),
            },
            PortInfo {
                host_port: 9090,
                container_port: 90,
                protocol: "grpc".into(),
            },
        ],
        started_at: "2026-01-01".into(),
    };
    assert_eq!(instance.ports_display(), "8080:80, 9090:90");
}

fn make_inspect_info(budget: Option<Budget>, tokens: u64, cost: f64) -> AgentInspectInfo {
    AgentInspectInfo {
        id: "id-123".into(),
        name: "test-agent".into(),
        image: "img:v1".into(),
        status: "running".into(),
        started_at: "2026-01-01T00:00:00Z".into(),
        ports: vec![],
        network_stats: NetworkStats {
            bytes_in: 1024,
            bytes_out: 2048,
            active_connections: 1,
        },
        token_usage: TokenUsage {
            total_tokens: tokens,
            prompt_tokens: tokens / 2,
            completion_tokens: tokens / 2,
            total_cost: cost,
        },
        recent_tool_calls: vec![ToolCallRecord {
            timestamp: "2026-01-01T00:01:00Z".into(),
            tool_name: "web-search".into(),
            status: "success".into(),
        }],
        budget,
    }
}

#[test]
fn budget_remaining_unlimited_when_no_budget() {
    let info = make_inspect_info(None, 5000, 0.50);
    assert_eq!(info.budget_remaining_display(), "unlimited");
}

#[test]
fn budget_remaining_shows_tokens_and_cost() {
    let info = make_inspect_info(
        Some(Budget {
            max_tokens: Some(10000),
            max_cost_usd: Some(1.0),
            max_duration_secs: None,
            max_tool_calls: None,
            on_exceed: BudgetAction::Stop,
        }),
        7000,
        0.35,
    );
    let display = info.budget_remaining_display();
    assert!(display.contains("3000 tokens"));
    assert!(display.contains("$0.6500"));
}

#[test]
fn budget_remaining_unlimited_when_no_limits_set() {
    let info = make_inspect_info(
        Some(Budget {
            max_tokens: None,
            max_cost_usd: None,
            max_duration_secs: None,
            max_tool_calls: None,
            on_exceed: BudgetAction::Stop,
        }),
        999,
        0.99,
    );
    assert_eq!(info.budget_remaining_display(), "unlimited");
}

#[test]
fn budget_remaining_saturates_at_zero() {
    let info = make_inspect_info(
        Some(Budget {
            max_tokens: Some(1000),
            max_cost_usd: None,
            max_duration_secs: None,
            max_tool_calls: None,
            on_exceed: BudgetAction::Stop,
        }),
        5000,
        0.0,
    );
    let display = info.budget_remaining_display();
    assert!(display.contains("0 tokens"));
}

#[test]
fn agent_instance_table_header() {
    let header = AgentInstance::table_header();
    assert!(header.contains("ID"));
    assert!(header.contains("NAME"));
    assert!(header.contains("STATUS"));
    assert!(header.contains("PORTS"));
    assert!(header.contains("IMAGE"));
}

#[test]
fn agent_instance_format_table_row() {
    let instance = AgentInstance {
        id: "abcdef123456".into(),
        name: "my-agent".into(),
        image: "agent:v1".into(),
        status: "running".into(),
        ports: vec![PortInfo {
            host_port: 8080,
            container_port: 80,
            protocol: "http".into(),
        }],
        started_at: "2026-01-01".into(),
    };
    let row = instance.format_table_row();
    assert!(row.contains("abcdef123456"));
    assert!(row.contains("my-agent"));
    assert!(row.contains("running"));
    assert!(row.contains("8080:80"));
    assert!(row.contains("agent:v1"));
}

#[test]
fn agent_instance_format_table_row_short_id() {
    let instance = AgentInstance {
        id: "short".into(),
        name: "x".into(),
        image: "i".into(),
        status: "s".into(),
        ports: vec![],
        started_at: "now".into(),
    };
    let row = instance.format_table_row();
    assert!(row.contains("short"));
}

#[test]
fn inspect_info_format_summary() {
    let info = make_inspect_info(None, 1000, 0.1);
    let summary = info.format_summary();
    assert!(summary.contains("Agent: test-agent"));
    assert!(summary.contains("ID: id-123"));
    assert!(summary.contains("Image: img:v1"));
    assert!(summary.contains("Status: running"));
}

#[test]
fn inspect_info_format_network() {
    let info = make_inspect_info(None, 0, 0.0);
    let net = info.format_network();
    assert!(net.contains("=== Network ==="));
    assert!(net.contains("Bytes In: 1024"));
    assert!(net.contains("Bytes Out: 2048"));
    assert!(net.contains("Connections: 1"));
}

#[test]
fn inspect_info_format_usage() {
    let info = make_inspect_info(
        Some(Budget {
            max_tokens: Some(10000),
            max_cost_usd: None,
            max_duration_secs: None,
            max_tool_calls: None,
            on_exceed: BudgetAction::Stop,
        }),
        5000,
        0.50,
    );
    let usage = info.format_usage();
    assert!(usage.contains("=== Usage ==="));
    assert!(usage.contains("Tokens Used: 5000"));
    assert!(usage.contains("Cost: $0.5000"));
    assert!(usage.contains("5000 tokens"));
}

#[test]
fn inspect_info_format_tool_calls() {
    let info = make_inspect_info(None, 0, 0.0);
    let tools = info.format_tool_calls();
    assert!(tools.contains("=== Tool Calls ==="));
    assert!(tools.contains("web-search"));
    assert!(tools.contains("success"));
}

#[test]
fn inspect_info_format_tool_calls_empty() {
    let mut info = make_inspect_info(None, 0, 0.0);
    info.recent_tool_calls = vec![];
    let tools = info.format_tool_calls();
    assert_eq!(tools, "=== Tool Calls ===");
}
#[test]
fn budget_remaining_clamps_to_zero_when_overdrawn() {
    let info = make_inspect_info(
        Some(Budget {
            max_tokens: Some(1000),
            max_cost_usd: Some(1.0),
            max_duration_secs: None,
            max_tool_calls: None,
            on_exceed: BudgetAction::Stop,
        }),
        5000,
        3.50,
    );
    let display = info.budget_remaining_display();
    assert!(display.contains("0 tokens"));
    assert!(display.contains("$0.0000"));
    assert!(
        !display.contains("-"),
        "Budget remaining must not show negative values"
    );
}
