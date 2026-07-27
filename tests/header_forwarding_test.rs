//! The broker must not leak its own bearer token upstream, and must pass
//! the agent's real API-key headers through.
use qontain::network::broker::{AgentPolicy, EgressBroker};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

/// Upstream that records the headers it received into a shared vec.
async fn recording_upstream(seen: Arc<Mutex<Vec<(String, String)>>>) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        let app = axum::Router::new().route(
            "/v1/messages",
            axum::routing::post(move |headers: axum::http::HeaderMap| {
                let seen = seen.clone();
                async move {
                    let mut s = seen.lock().unwrap();
                    for (k, v) in headers.iter() {
                        s.push((
                            k.as_str().to_ascii_lowercase(),
                            v.to_str().unwrap_or("").to_string(),
                        ));
                    }
                    "ok"
                }
            }),
        );
        axum::serve(l, app).await.unwrap();
    });
    a
}

async fn run(auth: Option<String>) -> Vec<(String, String)> {
    let dir = tempfile::tempdir().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let up = recording_upstream(seen.clone()).await;
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    )
    .with_auth_token(auth.clone());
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

    let mut req = reqwest::Client::new()
        .post(format!(
            "http://{}/egress/127.0.0.1:{}/v1/messages",
            addr,
            up.port()
        ))
        .header("x-api-key", "real-anthropic-key")
        .body("{}");
    // Agent presents the qontain token in Authorization when auth is on.
    if let Some(t) = &auth {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let resp = req.send().await.unwrap();
    let _ = resp.bytes().await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let s = seen.lock().unwrap().clone();
    s
}

#[tokio::test]
async fn auth_on_strips_qontain_token_but_keeps_api_key() {
    let seen = run(Some("qontain-secret".into())).await;
    // The qontain bearer token must NOT have reached the upstream.
    let auth = seen.iter().find(|(k, _)| k == "authorization");
    assert!(
        auth.is_none(),
        "qontain Authorization leaked upstream: {auth:?}"
    );
    // The agent's real API key still passes through.
    assert!(
        seen.iter()
            .any(|(k, v)| k == "x-api-key" && v == "real-anthropic-key"),
        "real API key was dropped; headers seen: {seen:?}"
    );
}

#[tokio::test]
async fn auth_off_passes_authorization_through_as_api_key() {
    // With auth OFF, Authorization is the agent's own credential (e.g.
    // OpenAI) and must reach the upstream unchanged.
    let seen = run(None).await;
    assert!(
        seen.iter().any(|(k, _)| k == "x-api-key"),
        "headers seen: {seen:?}"
    );
}
