//! Regression: the broker must accept large (>2MB) request bodies — LLM
//! vision/large-context requests exceed axum's 2MB default and were
//! rejected with 413 before reaching admission. A configurable ceiling
//! (QONTAIN_MAX_REQUEST_BYTES, default 32MB) still bounds memory.
//!
//! Single sequential test: QONTAIN_MAX_REQUEST_BYTES is process-global, so
//! the accept-large and enforce-ceiling cases must not run in parallel.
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

async fn start_broker(up: SocketAddr) -> SocketAddr {
    let dir = tempfile::tempdir().unwrap();
    // keep tempdir alive for the process
    std::mem::forget(dir.path().to_path_buf());
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(std::env::temp_dir().join(format!("qbl-{}.json", up.port())))
            .unwrap(),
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
    addr
}

async fn post(addr: SocketAddr, up: SocketAddr, len: usize) -> u16 {
    reqwest::Client::new()
        .post(format!(
            "http://{}/egress/127.0.0.1:{}/v1/messages",
            addr,
            up.port()
        ))
        .body("x".repeat(len))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

#[tokio::test]
async fn request_body_limit_accepts_large_but_enforces_ceiling() {
    // --- Default (32MB) ceiling: a 5MB body (> axum's 2MB default) is
    // accepted and forwarded. ---
    let up = echo_upstream().await;
    let addr = start_broker(up).await;
    assert_eq!(
        post(addr, up, 5 * 1024 * 1024).await,
        200,
        "5MB body rejected under default ceiling"
    );

    // --- Low ceiling: a body over QONTAIN_MAX_REQUEST_BYTES is rejected
    // (413), proving the bound is enforced, not unbounded. Set BEFORE the
    // broker binds so the limit layer picks it up. ---
    unsafe {
        std::env::set_var("QONTAIN_MAX_REQUEST_BYTES", "1048576"); // 1 MB
    }
    let up2 = echo_upstream().await;
    let addr2 = start_broker(up2).await;
    let status = post(addr2, up2, 2 * 1024 * 1024).await;
    unsafe {
        std::env::remove_var("QONTAIN_MAX_REQUEST_BYTES");
    }
    assert_eq!(status, 413, "2MB body not rejected by 1MB ceiling");
}
