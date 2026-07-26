//! on_exceed semantics on the egress path. `stop` denies over-budget
//! requests; `warn` must let them through (soft limit) with a warning
//! recorded; `pause` is stop-like for egress (the request is held/denied
//! rather than silently spending).

use qontain::network::broker::{AgentPolicy, EgressBroker};
use qontain::spec::{Budget, BudgetAction};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;

async fn upstream() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        let app = axum::Router::new().route(
            "/v1/messages",
            axum::routing::post(|| async {
                (
                    axum::http::StatusCode::OK,
                    [("content-type", "application/json")],
                    r#"{"model":"claude-sonnet-4-5","usage":{"input_tokens":500,"output_tokens":500}}"#,
                )
            }),
        );
        axum::serve(l, app).await.unwrap();
    });
    a
}

async fn broker_with(
    action: BudgetAction,
    usage_path: std::path::PathBuf,
    up: SocketAddr,
) -> SocketAddr {
    // Pre-load usage so the agent is already over its 1000-token budget.
    UsageStore::with_path(usage_path.clone())
        .unwrap()
        .record("a", 2000, 0, 0.0, 0, 0)
        .unwrap();

    let broker = EgressBroker::new_insecure_for_tests(UsageStore::with_path(usage_path).unwrap());
    broker
        .register(AgentPolicy {
            agent_name: "a".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec![format!("127.0.0.1:{}", up.port())],
            budget: Some(Budget {
                max_tokens: Some(1000),
                max_cost_usd: None,
                max_duration_secs: None,
                max_tool_calls: None,
                on_exceed: action,
            }),
            tools_allowed: vec![],
        })
        .await;
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });
    addr
}

#[tokio::test]
async fn stop_denies_over_budget() {
    let dir = tempfile::tempdir().unwrap();
    let up = upstream().await;
    let addr = broker_with(BudgetAction::Stop, dir.path().join("u.json"), up).await;
    let r = reqwest::Client::new()
        .post(format!(
            "http://{}/egress/127.0.0.1:{}/v1/messages",
            addr,
            up.port()
        ))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 429, "stop must deny over-budget");
}

#[tokio::test]
async fn warn_allows_over_budget() {
    let dir = tempfile::tempdir().unwrap();
    let up = upstream().await;
    let addr = broker_with(BudgetAction::Warn, dir.path().join("u.json"), up).await;
    let r = reqwest::Client::new()
        .post(format!(
            "http://{}/egress/127.0.0.1:{}/v1/messages",
            addr,
            up.port()
        ))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        200,
        "warn must ALLOW over-budget (soft limit), not deny"
    );
}
