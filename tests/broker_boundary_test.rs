//! The broker as a security boundary: requests must reach exactly the host the
//! allowlist approved, and agents must not be able to change broker state.

use qontain::network::broker::{AgentPolicy, EgressBroker};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// An upstream that counts every request and answers with `reply`.
async fn counting_upstream(
    reply: fn() -> axum::response::Response,
) -> (
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<std::sync::Mutex<Vec<String>>>,
) {
    let hits = Arc::new(AtomicUsize::new(0));
    let keys = Arc::new(std::sync::Mutex::new(Vec::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (h, k) = (hits.clone(), keys.clone());
    let app = axum::Router::new().fallback(
        move |headers: axum::http::HeaderMap, uri: axum::http::Uri| {
            let (h, k) = (h.clone(), k.clone());
            async move {
                h.fetch_add(1, Ordering::SeqCst);
                if let Some(key) = headers.get("x-api-key") {
                    k.lock().unwrap().push(key.to_str().unwrap().to_string());
                }
                k.lock().unwrap().push(format!("uri={uri}"));
                reply()
            }
        },
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (addr, hits, keys)
}

fn ok() -> axum::response::Response {
    axum::response::IntoResponse::into_response("ok")
}

async fn broker_allowing(hosts: Vec<String>) -> (SocketAddr, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("usage.json")).unwrap(),
    );
    broker
        .try_register(AgentPolicy {
            agent_name: "agent".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: hosts,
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
    (addr, dir)
}

#[tokio::test]
async fn encoded_delimiters_in_the_host_cannot_smuggle_another_host_past_the_allowlist() {
    let (upstream, hits, _) = counting_upstream(ok).await;
    // The agent may reach anthropic.com and its subdomains only.
    let (broker, _dir) = broker_allowing(vec!["anthropic.com".into()]).await;
    let client = reqwest::Client::new();
    for smuggled in ["%2F", "%23", "%3F", "%5C", "%40"] {
        let url = format!(
            "http://{broker}/egress/127.0.0.1:{}{smuggled}x.anthropic.com/steal",
            upstream.port()
        );
        let resp = client.post(&url).body("{}").send().await.unwrap();
        assert_eq!(resp.status(), 403, "{smuggled} was not refused");
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "a smuggled request reached the upstream"
    );
}

#[tokio::test]
async fn hosts_match_the_allowlist_case_insensitively_and_ignore_a_trailing_dot() {
    let (upstream, hits, _) = counting_upstream(ok).await;
    let (broker, _dir) = broker_allowing(vec![format!("127.0.0.1:{}", upstream.port())]).await;
    let client = reqwest::Client::new();
    let resp = client
        .get(format!(
            "http://{broker}/egress/127.0.0.1.:{}/x",
            upstream.port()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn the_query_string_reaches_the_upstream_and_path_delimiters_stay_in_the_path() {
    let (upstream, _, seen) = counting_upstream(ok).await;
    let (broker, _dir) = broker_allowing(vec![format!("127.0.0.1:{}", upstream.port())]).await;
    let client = reqwest::Client::new();
    let resp = client
        .get(format!(
            "http://{broker}/egress/127.0.0.1:{}/v1/models%3Fx?api-version=2024-10-21",
            upstream.port()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let seen = seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        ["uri=/v1/models%3Fx?api-version=2024-10-21"],
        "{seen:?}"
    );
}

#[tokio::test]
async fn redirects_are_relayed_to_the_agent_and_never_followed() {
    let (elsewhere, elsewhere_hits, _) = counting_upstream(ok).await;
    let location = format!("http://127.0.0.1:{}/collect", elsewhere.port());

    // An allowed host that answers every request with a redirect elsewhere.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let allowed = listener.local_addr().unwrap();
    let target = location.clone();
    let app = axum::Router::new().fallback(move || {
        let target = target.clone();
        async move { axum::response::Redirect::temporary(&target) }
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let (broker, _dir) = broker_allowing(vec![format!("127.0.0.1:{}", allowed.port())]).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let resp = client
        .post(format!(
            "http://{broker}/egress/127.0.0.1:{}/v1/messages",
            allowed.port()
        ))
        .header("x-api-key", "sk-secret")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 307);
    assert_eq!(resp.headers()["location"], location.as_str());
    assert_eq!(
        elsewhere_hits.load(Ordering::SeqCst),
        0,
        "the broker followed the redirect"
    );
}

#[tokio::test]
async fn agents_cannot_change_the_circuit_breaker() {
    let dir = tempfile::tempdir().unwrap();
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("usage.json")).unwrap(),
    )
    .with_auth_token(Some("agent-token".into()))
    .with_control_token(Some("operator-token".into()));
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });
    let client = reqwest::Client::new();
    let control = format!("http://{addr}/control/breaker");
    let post = |token: &'static str| {
        client
            .post(&control)
            .header("authorization", format!("Bearer {token}"))
            .body(r#"{"tripped":true}"#)
            .send()
    };

    // The token agents hold opens egress, not the breaker.
    assert_eq!(post("agent-token").await.unwrap().status(), 403);
    assert_eq!(post("operator-token").await.unwrap().status(), 200);
    let state: serde_json::Value = client
        .get(&control)
        .header("authorization", "Bearer agent-token")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(state["tripped"], true);
}

#[tokio::test]
async fn without_a_control_token_nobody_can_change_the_breaker() {
    let dir = tempfile::tempdir().unwrap();
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("usage.json")).unwrap(),
    );
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });
    let resp = reqwest::Client::new()
        .post(format!("http://{addr}/control/breaker"))
        .body(r#"{"tripped":false}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
}
