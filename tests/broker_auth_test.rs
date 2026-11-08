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
        ..Default::default()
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
    broker.try_register(policy(&up)).await.unwrap();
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
    broker.try_register(policy(&up)).await.unwrap();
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
    broker.try_register(policy(&up)).await.unwrap();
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

#[tokio::test]
async fn breaker_control_endpoint_trips_and_resets_at_runtime() {
    let dir = tempfile::tempdir().unwrap();
    let up = upstream().await;
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    )
    .with_control_token(Some("operator".into()));
    broker.try_register(policy(&up)).await.unwrap();
    let addr = serve(broker).await;
    let c = reqwest::Client::new();
    let egress = format!("http://{}/egress/127.0.0.1:{}/v1/messages", addr, up.port());
    let ctl = format!("http://{}/control/breaker", addr);

    // Initially healthy: egress flows, breaker reports not tripped.
    assert_eq!(
        c.post(&egress).body("{}").send().await.unwrap().status(),
        200
    );
    let g = c.get(&ctl).send().await.unwrap();
    assert_eq!(g.status(), 200);
    assert!(g.text().await.unwrap().contains("\"tripped\":false"));

    // Trip via the control endpoint (no restart).
    let t = c
        .post(&ctl)
        .header("authorization", "Bearer operator")
        .body(r#"{"tripped":true}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(t.status(), 200);
    assert!(t.text().await.unwrap().contains("\"tripped\":true"));

    // Egress now halted with 503.
    assert_eq!(
        c.post(&egress).body("{}").send().await.unwrap().status(),
        503
    );

    // Reset via the endpoint — egress flows again WITHOUT a restart.
    let r = c
        .post(&ctl)
        .header("authorization", "Bearer operator")
        .body(r#"{"tripped":false}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(
        c.post(&egress).body("{}").send().await.unwrap().status(),
        200
    );
}

#[tokio::test]
async fn breaker_control_requires_auth_when_enabled() {
    let dir = tempfile::tempdir().unwrap();
    let up = upstream().await;
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    )
    .with_auth_token(Some("s3cret".into()))
    .with_control_token(Some("operator".into()));
    broker.try_register(policy(&up)).await.unwrap();
    let addr = serve(broker).await;
    let c = reqwest::Client::new();
    let ctl = format!("http://{}/control/breaker", addr);
    let post = |token: Option<&'static str>| {
        let mut request = c.post(&ctl).body(r#"{"tripped":true}"#);
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        request.send()
    };

    // Reading the state needs the broker token.
    assert_eq!(c.get(&ctl).send().await.unwrap().status(), 401);
    // Changing it needs the control token; the broker token is not enough.
    assert_eq!(post(None).await.unwrap().status(), 403);
    assert_eq!(post(Some("s3cret")).await.unwrap().status(), 403);
    assert_eq!(post(Some("operator")).await.unwrap().status(), 200);
}

#[tokio::test]
async fn breaker_control_rejects_malformed_body() {
    let dir = tempfile::tempdir().unwrap();
    let up = upstream().await;
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    )
    .with_control_token(Some("operator".into()));
    broker.try_register(policy(&up)).await.unwrap();
    let addr = serve(broker).await;
    let r = reqwest::Client::new()
        .post(format!("http://{}/control/breaker", addr))
        .header("authorization", "Bearer operator")
        .body("not json")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 422);
}

#[tokio::test]
async fn metrics_open_by_default_even_with_auth_on() {
    // Auth token set, but metrics_auth NOT enabled -> /metrics stays open so
    // Prometheus scraping works unchanged. /healthz always open.
    let dir = tempfile::tempdir().unwrap();
    let up = upstream().await;
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    )
    .with_auth_token(Some("s3cret".into()));
    broker.try_register(policy(&up)).await.unwrap();
    let addr = serve(broker).await;
    let c = reqwest::Client::new();
    assert_eq!(
        c.get(format!("http://{}/metrics", addr))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        c.get(format!("http://{}/healthz", addr))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
}

#[tokio::test]
async fn metrics_auth_opt_in_requires_token() {
    let dir = tempfile::tempdir().unwrap();
    let up = upstream().await;
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    )
    .with_auth_token(Some("s3cret".into()))
    .with_metrics_auth(true);
    broker.try_register(policy(&up)).await.unwrap();
    let addr = serve(broker).await;
    let c = reqwest::Client::new();

    // Now /metrics requires the token.
    assert_eq!(
        c.get(format!("http://{}/metrics", addr))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let ok = c
        .get(format!("http://{}/metrics", addr))
        .header("authorization", "Bearer s3cret")
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
    assert!(
        ok.text()
            .await
            .unwrap()
            .contains("qontain_egress_requests_total")
    );
    // /healthz still open even with metrics_auth on.
    assert_eq!(
        c.get(format!("http://{}/healthz", addr))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
}

#[tokio::test]
async fn metrics_auth_flag_noop_without_token() {
    // metrics_auth requested but no token set -> still open (nothing to
    // authenticate against; must not lock out with an unsatisfiable gate).
    let dir = tempfile::tempdir().unwrap();
    let up = upstream().await;
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    )
    .with_metrics_auth(true); // no with_auth_token
    broker.try_register(policy(&up)).await.unwrap();
    let addr = serve(broker).await;
    assert_eq!(
        reqwest::Client::new()
            .get(format!("http://{}/metrics", addr))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
}

#[tokio::test]
async fn the_broker_token_is_accepted_in_its_own_header_or_as_any_case_bearer() {
    let dir = tempfile::tempdir().unwrap();
    let up = upstream().await;
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    )
    .with_auth_token(Some("s3cret".into()));
    broker.try_register(policy(&up)).await.unwrap();
    let addr = serve(broker).await;
    let url = format!("http://{}/egress/127.0.0.1:{}/v1/messages", addr, up.port());
    let c = reqwest::Client::new();
    for (header, value, status) in [
        ("x-qontain-token", "s3cret", 200),
        ("x-qontain-token", "wrong", 401),
        ("authorization", "bearer s3cret", 200),
        ("authorization", "BEARER s3cret", 200),
        ("authorization", "Bearer s3cret-but-longer", 401),
    ] {
        let resp = c
            .post(&url)
            .header(header, value)
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), status, "{header}: {value}");
    }
}
