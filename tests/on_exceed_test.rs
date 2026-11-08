//! on_exceed on the egress path: `stop` and `pause` deny over-budget
//! requests before they reach the upstream; `warn` lets them through, still
//! metered, and records them as allowed over budget.

use qontain::network::broker::{AgentPolicy, EgressBroker};
use qontain::spec::{Budget, BudgetAction};
use qontain::state::events::{EventKind, EventLog, Outcome};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

async fn upstream(hits: Arc<AtomicUsize>) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        let app = axum::Router::new().route(
            "/v1/messages",
            axum::routing::post(move || {
                hits.fetch_add(1, Ordering::SeqCst);
                async {
                    (
                        axum::http::StatusCode::OK,
                        [("content-type", "application/json")],
                        r#"{"model":"claude-sonnet-4-5","usage":{"input_tokens":500,"output_tokens":500}}"#,
                    )
                }
            }),
        );
        axum::serve(l, app).await.unwrap();
    });
    a
}

struct Run {
    status: u16,
    upstream_hits: usize,
    usage: UsageStore,
    events: Vec<qontain::state::events::Event>,
    _dir: tempfile::TempDir,
}

/// One request from an agent already 2000 tokens into a 1000-token budget.
async fn over_budget_request(action: BudgetAction) -> Run {
    let dir = tempfile::tempdir().unwrap();
    let usage_path = dir.path().join("u.json");
    let events_path = dir.path().join("run.jsonl");
    UsageStore::with_path(usage_path.clone())
        .unwrap()
        .record("a", 2000, 0, 0.0, 0, 0)
        .unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let up = upstream(hits.clone()).await;

    let broker =
        EgressBroker::new_insecure_for_tests(UsageStore::with_path(usage_path.clone()).unwrap());
    broker
        .attach_event_log(Arc::new(
            EventLog::create_at("run", events_path.clone()).unwrap(),
        ))
        .await;
    broker
        .try_register(AgentPolicy {
            agent_name: "a".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec![format!("127.0.0.1:{}", up.port())],
            budget: Some(Budget {
                max_tokens: Some(1000),
                max_cost_usd: None,
                max_duration_secs: None,
                max_tool_calls: None,
                max_concurrent_requests: None,
                on_exceed: action,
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

    let r = reqwest::Client::new()
        .post(format!(
            "http://{}/egress/127.0.0.1:{}/v1/messages",
            addr,
            up.port()
        ))
        .body(r#"{"max_tokens":100}"#)
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    let _ = r.bytes().await;
    Run {
        status,
        upstream_hits: hits.load(Ordering::SeqCst),
        usage: UsageStore::with_path(usage_path).unwrap(),
        events: EventLog::read_at(&events_path).unwrap(),
        _dir: dir,
    }
}

#[tokio::test]
async fn stop_denies_over_budget() {
    let run = over_budget_request(BudgetAction::Stop).await;
    assert_eq!(run.status, 429);
    assert_eq!(run.upstream_hits, 0);
    assert_eq!(run.events[0].kind, EventKind::EgressDenied);
    assert_eq!(run.events[0].outcome(), Some(Outcome::DeniedBudget));
}

#[tokio::test]
async fn pause_denies_over_budget_like_stop() {
    let run = over_budget_request(BudgetAction::Pause).await;
    assert_eq!(run.status, 429, "pause must not let the request spend");
    assert_eq!(run.upstream_hits, 0);
    assert_eq!(run.usage.get("a").unwrap().total_tokens(), 2000);
    assert_eq!(run.events[0].outcome(), Some(Outcome::DeniedBudget));
}

#[tokio::test]
async fn warn_allows_over_budget_and_still_meters_it() {
    let run = over_budget_request(BudgetAction::Warn).await;
    assert_eq!(run.status, 200, "warn must allow over-budget (soft limit)");
    assert_eq!(run.upstream_hits, 1);

    let usage = run.usage.get("a").unwrap();
    assert_eq!(
        usage.total_tokens(),
        3000,
        "the over-budget request was not metered"
    );
    assert_eq!(usage.requests, 2);
    assert_eq!(
        run.usage.reservation_count("a"),
        0,
        "its reservation was never released"
    );

    // Recorded as an allowed egress, not as a denial.
    assert_eq!(run.events.len(), 1, "{:?}", run.events);
    assert_eq!(run.events[0].kind, EventKind::Egress);
    assert_eq!(run.events[0].outcome(), Some(Outcome::AllowedOverBudget));
    assert_eq!(run.events[0].detail["prompt_tokens"], 500);
}
