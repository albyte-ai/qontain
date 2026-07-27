//! Broker metrics + correlation-id integration.
use qontain::network::broker::{AgentPolicy, EgressBroker};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;

async fn upstream() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        let app = axum::Router::new().route("/v1/messages", axum::routing::post(|| async {
            (axum::http::StatusCode::OK,
             [("content-type","application/json")],
             r#"{"model":"claude-sonnet-4-5","usage":{"input_tokens":600,"output_tokens":400}}"#)
        }));
        axum::serve(l, app).await.unwrap();
    });
    a
}

#[tokio::test]
async fn metrics_endpoint_counts_egress_and_denials_and_tokens() {
    let dir = tempfile::tempdir().unwrap();
    let up = upstream().await;
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    );
    broker
        .register(AgentPolicy {
            agent_name: "a".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec![format!("127.0.0.1:{}", up.port())],
            budget: None,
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
    let c = reqwest::Client::new();

    // 1 allowed egress (drain so the async meter task records tokens)
    let ok = c
        .post(format!(
            "http://{}/egress/127.0.0.1:{}/v1/messages",
            addr,
            up.port()
        ))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
    let _ = ok.bytes().await;
    // 1 denied egress (not in allowlist)
    let denied = c
        .post(format!("http://{}/egress/evil.com/x", addr))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 403);

    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    let metrics = c
        .get(format!("http://{}/metrics", addr))
        .send()
        .await
        .unwrap();
    assert_eq!(metrics.status(), 200);
    let body = metrics.text().await.unwrap();
    assert!(
        body.contains("qontain_egress_requests_total 1"),
        "body: {body}"
    );
    assert!(
        body.contains("qontain_egress_denied_total 1"),
        "body: {body}"
    );
    assert!(
        body.contains("qontain_prompt_tokens_total 600"),
        "body: {body}"
    );
    assert!(
        body.contains("qontain_completion_tokens_total 400"),
        "body: {body}"
    );
    // Prometheus format sanity
    assert!(body.contains("# TYPE qontain_cost_usd_total counter"));
}
