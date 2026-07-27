//! Broker auth (bearer token) + circuit breaker (kill switch).
use qontain::network::broker::{AgentPolicy, EgressBroker};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;

async fn upstream() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        let app = axum::Router::new().route("/v1/messages", axum::routing::post(|| async { "ok" }));
        axum::serve(l, app).await.unwrap();
    });
    a
}

async fn serve(broker: EgressBroker) -> SocketAddr {
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });
    addr
}

fn policy(up: &SocketAddr) -> AgentPolicy {
    AgentPolicy {
        agent_name: "a".into(),
        source_ips: vec!["127.0.0.1".into()],
        allowed_hosts: vec![format!("127.0.0.1:{}", up.port())],
        budget: None,
        tools_allowed: vec![],
    }
}

#[tokio::test]
async fn auth_required_rejects_without_token_allows_with() {
    let dir = tempfile::tempdir().unwrap();
    let up = upstream().await;
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    )
    .with_auth_token(Some("s3cret".into()));
    broker.register(policy(&up)).await;
    let addr = serve(broker).await;
    let url = format!("http://{}/egress/127.0.0.1:{}/v1/messages", addr, up.port());
    let c = reqwest::Client::new();

    // No token -> 401
    let no = c.post(&url).body("{}").send().await.unwrap();
    assert_eq!(no.status(), 401);

    // Wrong token -> 401
    let wrong = c
        .post(&url)
        .header("authorization", "Bearer nope")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), 401);

    // Correct token -> 200
    let ok = c
        .post(&url)
        .header("authorization", "Bearer s3cret")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);

    // Health + metrics stay OPEN regardless of auth.
    assert_eq!(
        c.get(format!("http://{}/healthz", addr))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        c.get(format!("http://{}/metrics", addr))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
}

#[tokio::test]
async fn auth_disabled_by_default_and_empty_token() {
    let dir = tempfile::tempdir().unwrap();
    let up = upstream().await;
    // empty token string must be treated as auth-OFF, not "token is ''"
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    )
    .with_auth_token(Some("".into()));
    broker.register(policy(&up)).await;
    let addr = serve(broker).await;
    let ok = reqwest::Client::new()
        .post(format!(
            "http://{}/egress/127.0.0.1:{}/v1/messages",
            addr,
            up.port()
        ))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200, "empty token should mean auth disabled");
}

#[tokio::test]
async fn circuit_breaker_halts_all_egress_with_503() {
    let dir = tempfile::tempdir().unwrap();
    let up = upstream().await;
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    );
    broker.register(policy(&up)).await;
    let breaker = broker.breaker();
    let addr = serve(broker).await;
    let url = format!("http://{}/egress/127.0.0.1:{}/v1/messages", addr, up.port());
    let c = reqwest::Client::new();

    // Before trip: allowed.
    assert_eq!(c.post(&url).body("{}").send().await.unwrap().status(), 200);

    // Trip the breaker (the kill switch).
    breaker.store(true, Ordering::Relaxed);

    // After trip: 503, upstream never touched.
    let tripped = c.post(&url).body("{}").send().await.unwrap();
    assert_eq!(tripped.status(), 503);
    assert!(tripped.text().await.unwrap().contains("circuit breaker"));

    // Health still works during an incident.
    assert_eq!(
        c.get(format!("http://{}/healthz", addr))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
}
