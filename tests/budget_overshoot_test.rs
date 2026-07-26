//! Regression: a concurrent burst must not overshoot a token/cost budget.
//! Before the reservation fix, 50 parallel requests all read pre-burst
//! usage=0 and every one was admitted (50x a 1000-token budget). Now an
//! up-front reservation counts in-flight requests against the ceiling.

use qontain::network::broker::{AgentPolicy, EgressBroker};
use qontain::spec::{Budget, BudgetAction};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;

async fn mock_big_token_upstream() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = axum::Router::new().route(
        "/v1/messages",
        axum::routing::post(|| async {
            (
                axum::http::StatusCode::OK,
                [("content-type", "application/json")],
                // 1000 tokens per call
                r#"{"model":"claude-sonnet-4-5","usage":{"input_tokens":500,"output_tokens":500}}"#,
            )
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn measure_token_budget_overshoot_under_burst() {
    let dir = tempfile::tempdir().unwrap();
    let usage_path = dir.path().join("usage.json");
    let upstream = mock_big_token_upstream().await;

    let usage = UsageStore::with_path(usage_path.clone()).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage);
    broker
        .register(AgentPolicy {
            agent_name: "greedy".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec![format!("127.0.0.1:{}", upstream.port())],
            budget: Some(Budget {
                max_tokens: Some(1000), // budget = ONE call's worth
                max_cost_usd: None,
                max_duration_secs: None,
                max_tool_calls: None,
                on_exceed: BudgetAction::Stop,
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

    // Fire 50 concurrent requests at a 1000-token budget.
    let url = format!(
        "http://{}/egress/127.0.0.1:{}/v1/messages",
        addr,
        upstream.port()
    );
    let mut handles = Vec::new();
    for _ in 0..50 {
        let u = url.clone();
        handles.push(tokio::spawn(async move {
            let c = reqwest::Client::new();
            match c.post(&u).body("{}").send().await {
                Ok(r) => {
                    let status = r.status().as_u16();
                    // Drain the body fully so the broker's streaming meter
                    // task completes (metering happens after stream end).
                    let _ = r.bytes().await;
                    status
                }
                Err(_) => 0,
            }
        }));
    }
    let mut ok = 0;
    for h in handles {
        if let Ok(200) = h.await {
            ok += 1;
        }
    }

    // Metering is async (spawned after the stream drains); give it a beat.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let final_tokens = UsageStore::with_path(usage_path)
        .unwrap()
        .get("greedy")
        .unwrap()
        .total_tokens();

    eprintln!(
        "OVERSHOOT PROBE: budget=1000, admitted={}, final_tokens={} ({}x budget)",
        ok,
        final_tokens,
        final_tokens / 1000
    );

    // Reservation makes admission pessimistic: each request reserves
    // >= its max_tokens estimate, so a 1000-token budget admits exactly one
    // request (the mock returns 1000 tokens/call). No burst overshoot.
    assert_eq!(ok, 1, "expected exactly 1 admitted, got {ok}");
    assert_eq!(final_tokens, 1000, "budget overshot: {final_tokens} tokens");
}

#[tokio::test]
async fn reservations_release_so_serial_requests_within_budget_succeed() {
    // A generous budget must admit many *serial* requests: each reservation
    // is released after its response, so recorded usage (not stale
    // reservations) governs subsequent admissions.
    let dir = tempfile::tempdir().unwrap();
    let usage_path = dir.path().join("usage.json");
    let upstream = mock_big_token_upstream().await; // 1000 tokens/call

    let usage = UsageStore::with_path(usage_path.clone()).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage);
    broker
        .register(AgentPolicy {
            agent_name: "steady".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec![format!("127.0.0.1:{}", upstream.port())],
            budget: Some(Budget {
                max_tokens: Some(10_000), // room for ~10 calls
                max_cost_usd: None,
                max_duration_secs: None,
                max_tool_calls: None,
                on_exceed: BudgetAction::Stop,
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

    let url = format!(
        "http://{}/egress/127.0.0.1:{}/v1/messages",
        addr,
        upstream.port()
    );
    let client = reqwest::Client::new();
    let mut ok = 0;
    // Serial requests; body carries max_tokens=500 so estimate ~ 500+ each.
    for _ in 0..8 {
        let r = client
            .post(&url)
            .body(r#"{"max_tokens":500}"#)
            .send()
            .await
            .unwrap();
        let status = r.status();
        // Drain the stream so the meter task records + releases the
        // reservation before the next request's admission check.
        let _ = r.bytes().await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        if status == 200 {
            ok += 1;
        }
    }
    // With 10k budget and 1000 recorded tokens/call, at least 8 serial
    // calls succeed (reservations were released, not leaked).
    assert!(
        ok >= 8,
        "reservations leaked: only {ok}/8 serial calls admitted"
    );
}
