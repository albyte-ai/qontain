//! A concurrent burst must not overshoot a token budget: each admitted
//! request reserves its estimate, so in-flight requests count against the
//! ceiling before any of them is metered.

use qontain::network::broker::{AgentPolicy, EgressBroker};
use qontain::spec::{Budget, BudgetAction};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;

/// Answers every call with 1 input token and `output` output tokens.
async fn mock_upstream(output: u64) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let body = format!(
        r#"{{"model":"claude-sonnet-4-5","usage":{{"input_tokens":1,"output_tokens":{output}}}}}"#
    );
    let app = axum::Router::new().route(
        "/v1/messages",
        axum::routing::post(move || {
            let body = body.clone();
            async move {
                (
                    axum::http::StatusCode::OK,
                    [("content-type", "application/json")],
                    body,
                )
            }
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

async fn broker_with_budget(
    usage_path: std::path::PathBuf,
    upstream: SocketAddr,
    max_tokens: u64,
) -> SocketAddr {
    let broker = EgressBroker::new_insecure_for_tests(UsageStore::with_path(usage_path).unwrap());
    broker
        .try_register(AgentPolicy {
            agent_name: "greedy".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec![format!("127.0.0.1:{}", upstream.port())],
            budget: Some(Budget {
                max_tokens: Some(max_tokens),
                max_cost_usd: None,
                max_duration_secs: None,
                max_tool_calls: None,
                max_concurrent_requests: None,
                on_exceed: BudgetAction::Stop,
                ..Default::default()
            }),
            tools_allowed: vec![],
            ..Default::default()
        })
        .await
        .unwrap();
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_concurrent_burst_never_spends_past_the_token_budget() {
    let dir = tempfile::tempdir().unwrap();
    let usage_path = dir.path().join("usage.json");
    // Responses stay within the request's max_tokens, as real ones do.
    let upstream = mock_upstream(500).await;
    let addr = broker_with_budget(usage_path.clone(), upstream, 1000).await;

    // Each request is estimated at 18/4 + 500 = 504 tokens; two would
    // exceed the 1000-token budget.
    let url = format!(
        "http://{}/egress/127.0.0.1:{}/v1/messages",
        addr,
        upstream.port()
    );
    let mut handles = Vec::new();
    for _ in 0..50 {
        let u = url.clone();
        handles.push(tokio::spawn(async move {
            let r = reqwest::Client::new()
                .post(&u)
                .body(r#"{"max_tokens":500}"#)
                .send()
                .await
                .unwrap();
            let status = r.status().as_u16();
            let _ = r.bytes().await;
            status
        }));
    }
    let mut ok = 0;
    for h in handles {
        if h.await.unwrap() == 200 {
            ok += 1;
        }
    }

    let spent = UsageStore::with_path(usage_path)
        .unwrap()
        .get("greedy")
        .unwrap()
        .total_tokens();
    assert_eq!(ok, 1, "expected exactly 1 admitted, got {ok}");
    assert_eq!(spent, 501);
    assert!(spent <= 1000, "budget overshot: {spent} tokens");
}

#[tokio::test]
async fn reservations_release_so_serial_requests_within_budget_succeed() {
    let dir = tempfile::tempdir().unwrap();
    let usage_path = dir.path().join("usage.json");
    let upstream = mock_upstream(999).await; // 1000 tokens per call
    let addr = broker_with_budget(usage_path.clone(), upstream, 10_000).await;

    let url = format!(
        "http://{}/egress/127.0.0.1:{}/v1/messages",
        addr,
        upstream.port()
    );
    let client = reqwest::Client::new();
    let mut statuses = Vec::new();
    // Estimated at 1004 tokens each: after k calls, k*1000 + 1004 <= 10000
    // admits the first 9.
    for _ in 0..10 {
        let r = client
            .post(&url)
            .body(r#"{"max_tokens":1000}"#)
            .send()
            .await
            .unwrap();
        statuses.push(r.status().as_u16());
        let _ = r.bytes().await;
    }
    assert_eq!(
        &statuses[..9],
        &[200; 9],
        "reservations leaked: {statuses:?}"
    );
    assert_eq!(statuses[9], 429);
}
