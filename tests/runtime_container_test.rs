use qontain::runtime::container::{
    AgentInspectInfo, AgentInstance, ContainerRuntime, MockRuntime, NetworkStats, PortInfo,
    Runtime, StartConfig, TokenUsage, ToolCallRecord,
};
use qontain::spec::{AgentSpec, Budget, BudgetAction};

#[tokio::test]
async fn start_agent_returns_valid_uuid() {
    let mock = MockRuntime {
        agents: vec![],
        inspect_result: None,
    };
    let spec = AgentSpec::parse(
        r#"
name: test-agent
version: "1.0"
runtime:
  base: python:3.12
  isolation: container
model: test-model
entrypoint: agent.py
"#,
    )
    .unwrap();
    let config = StartConfig {
        name: "test-instance".into(),
        ports: vec!["8080:8080".into()],
        env: vec![],
        network: None,
        detach: true,
        broker_port: None,
        broker: None,
    };
    let id = mock.start_agent(&spec, &config).await.unwrap();
    assert_eq!(id.len(), 36);
    assert_eq!(id.chars().filter(|c| *c == '-').count(), 4);
}

#[tokio::test]
async fn start_agent_produces_unique_ids_per_call() {
    let mock = MockRuntime {
        agents: vec![],
        inspect_result: None,
    };
    let spec = AgentSpec::parse(
        r#"
name: test-agent
version: "1.0"
runtime:
  base: python:3.12
  isolation: container
model: test-model
entrypoint: agent.py
"#,
    )
    .unwrap();
    let config = StartConfig {
        name: "agent-a".into(),
        ports: vec![],
        env: vec![],
        network: None,
        detach: true,
        broker_port: None,
        broker: None,
    };
    let id1 = mock.start_agent(&spec, &config).await.unwrap();
    let id2 = mock.start_agent(&spec, &config).await.unwrap();
    assert_ne!(id1, id2);
}

#[tokio::test]
async fn stop_agent_succeeds() {
    let mock = MockRuntime {
        agents: vec![],
        inspect_result: None,
    };
    assert!(mock.stop_agent("some-agent", false, 10).await.is_ok());
}

#[tokio::test]
async fn stop_agent_force_succeeds() {
    let mock = MockRuntime {
        agents: vec![],
        inspect_result: None,
    };
    assert!(mock.stop_agent("some-agent", true, 0).await.is_ok());
}

#[tokio::test]
async fn list_agents_empty_mock() {
    let mock = MockRuntime {
        agents: vec![],
        inspect_result: None,
    };
    let agents = mock.list_agents(false).await.unwrap();
    assert!(agents.is_empty());
}

#[tokio::test]
async fn logs_returns_ok() {
    let mock = MockRuntime {
        agents: vec![],
        inspect_result: None,
    };
    assert!(mock.logs("agent-1", false, "100", false).await.is_ok());
}

#[tokio::test]
async fn inspect_returns_not_found() {
    let mock = MockRuntime {
        agents: vec![],
        inspect_result: None,
    };
    let result = mock.inspect("nonexistent").await;
    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("No running agent found")
    );
}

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

#[tokio::test]
async fn mock_runtime_list_agents_returns_data() {
    let mock = MockRuntime {
        agents: vec![
            AgentInstance {
                id: "abcdef123456789".into(),
                name: "researcher".into(),
                image: "researcher:v1".into(),
                status: "running".into(),
                ports: vec![PortInfo {
                    host_port: 8080,
                    container_port: 80,
                    protocol: "http".into(),
                }],
                started_at: "2026-01-01".into(),
            },
            AgentInstance {
                id: "987654321fedcba".into(),
                name: "coder".into(),
                image: "coder:v2".into(),
                status: "running".into(),
                ports: vec![],
                started_at: "2026-01-01".into(),
            },
        ],
        inspect_result: None,
    };

    let agents = mock.list_agents(false).await.unwrap();
    assert_eq!(agents.len(), 2);
    assert_eq!(agents[0].name, "researcher");
    assert_eq!(agents[1].name, "coder");
}

#[tokio::test]
async fn mock_runtime_inspect_returns_data() {
    let mock = MockRuntime {
        agents: vec![],
        inspect_result: Some(make_inspect_info(
            Some(Budget {
                max_tokens: Some(10000),
                max_cost_usd: Some(2.0),
                max_duration_secs: None,
                max_tool_calls: Some(50),
                on_exceed: BudgetAction::Pause,
            }),
            3000,
            0.45,
        )),
    };

    let info = mock.inspect("any-agent").await.unwrap();
    assert_eq!(info.name, "test-agent");
    assert_eq!(info.token_usage.total_tokens, 3000);
}

#[tokio::test]
async fn mock_runtime_inspect_none_returns_error() {
    let mock = MockRuntime {
        agents: vec![],
        inspect_result: None,
    };

    let result = mock.inspect("missing").await;
    assert!(result.is_err());
}

#[tokio::test]
async fn mock_runtime_start_returns_uuid() {
    let mock = MockRuntime {
        agents: vec![],
        inspect_result: None,
    };
    let spec = AgentSpec::parse(
        r#"
name: test
version: "1.0"
runtime:
  base: python:3.12
model: m
entrypoint: a.py
"#,
    )
    .unwrap();
    let config = StartConfig {
        name: "x".into(),
        ports: vec![],
        env: vec![],
        network: None,
        detach: true,
        broker_port: None,
        broker: None,
    };
    let id = mock.start_agent(&spec, &config).await.unwrap();
    assert_eq!(id.len(), 36);
}

#[tokio::test]
async fn mock_runtime_stop_succeeds() {
    let mock = MockRuntime {
        agents: vec![],
        inspect_result: None,
    };
    assert!(mock.stop_agent("x", true, 5).await.is_ok());
}

#[tokio::test]
async fn mock_runtime_logs_succeeds() {
    let mock = MockRuntime {
        agents: vec![],
        inspect_result: None,
    };
    assert!(mock.logs("x", false, "100", false).await.is_ok());
}

#[tokio::test]
async fn mock_runtime_attach_succeeds() {
    let mock = MockRuntime {
        agents: vec![],
        inspect_result: None,
    };
    assert!(mock.attach("x").await.is_ok());
}

// SIGINT tests moved to tests/sigint_test.rs to avoid interfering with other tests.

#[tokio::test(flavor = "current_thread")]
#[ignore] // Run with: cargo test -- --ignored
async fn container_runtime_attach_returns_on_sigint() {
    let runtime = ContainerRuntime::new().await.unwrap();

    let handle = tokio::spawn(async move { runtime.attach("test-container").await });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    unsafe {
        libc::raise(libc::SIGINT);
    }

    let result = handle.await.unwrap();
    assert!(result.is_ok());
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

#[tokio::test]
async fn mock_stop_succeeds_for_any_agent() {
    let mock = MockRuntime {
        agents: vec![],
        inspect_result: None,
    };
    assert!(mock.stop_agent("anything", false, 10).await.is_ok());
    assert!(mock.stop_agent("anything", true, 0).await.is_ok());
}

#[tokio::test]
async fn mock_logs_succeeds() {
    let mock = MockRuntime {
        agents: vec![],
        inspect_result: None,
    };
    assert!(mock.logs("anything", false, "50", false).await.is_ok());
}

#[tokio::test]
async fn mock_inspect_not_found() {
    let mock = MockRuntime {
        agents: vec![],
        inspect_result: None,
    };
    let result = mock.inspect("anything").await;
    assert!(result.is_err());
}

#[tokio::test]
async fn mock_list_empty() {
    let mock = MockRuntime {
        agents: vec![],
        inspect_result: None,
    };
    let agents = mock.list_agents(false).await.unwrap();
    assert!(agents.is_empty());
}
