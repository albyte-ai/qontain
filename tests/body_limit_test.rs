//! The broker accepts request bodies well past axum's 2 MB default (vision
//! and long-context requests need it) and still enforces a ceiling.
use qontain::network::broker::{AgentPolicy, EgressBroker};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;

async fn echo_upstream() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        let app = axum::Router::new()
            .route(
                "/v1/messages",
                axum::routing::post(
                    |b: axum::body::Bytes| async move { format!("got {}", b.len()) },
                ),
            )
            .layer(axum::extract::DefaultBodyLimit::disable());
        axum::serve(l, app).await.unwrap();
    });
    a
}

async fn post(max_body_bytes: Option<usize>, len: usize) -> (u16, String, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let up = echo_upstream().await;
    let mut broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    );
    if let Some(max) = max_body_bytes {
        broker = broker.with_max_body_bytes(max);
    }
    broker
        .try_register(AgentPolicy {
            agent_name: "a".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec![format!("127.0.0.1:{}", up.port())],
            budget: None,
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
    let resp = reqwest::Client::new()
        .post(format!(
            "http://{}/egress/127.0.0.1:{}/v1/messages",
            addr,
            up.port()
        ))
        .body("x".repeat(len))
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    (status, resp.text().await.unwrap(), dir)
}

#[tokio::test]
async fn bodies_larger_than_axums_default_are_forwarded_whole() {
    let (status, body, _dir) = post(None, 5 * 1024 * 1024).await;
    assert_eq!(status, 200, "5MB body rejected under the default ceiling");
    assert_eq!(body, format!("got {}", 5 * 1024 * 1024));
}

#[tokio::test]
async fn bodies_over_the_configured_ceiling_are_refused() {
    let (status, _, _dir) = post(Some(1024 * 1024), 2 * 1024 * 1024).await;
    assert_eq!(status, 413, "2MB body not rejected by a 1MB ceiling");
}
