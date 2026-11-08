//! The broker's gates (auth, circuit breaker) hold under concurrent load.
//!
//! The upstream COUNTS actual arrivals, so we can prove things the response
//! codes alone can't: that no request physically reached the upstream after
//! the breaker was observed tripped, and that no unauthenticated request
//! ever arrived.

use qontain::network::broker::{AgentPolicy, EgressBroker};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Upstream that counts every request that actually reaches it.
async fn counting_upstream(hits: Arc<AtomicU64>) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        let app = axum::Router::new().route(
            "/v1/messages",
            axum::routing::post(move || {
                let hits = hits.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    (
                        axum::http::StatusCode::OK,
                        [("content-type", "application/json")],
                        r#"{"model":"claude-sonnet-4-5","usage":{"input_tokens":1,"output_tokens":1}}"#,
                    )
                }
            }),
        );
        axum::serve(l, app).await.unwrap();
    });
    a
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

/// Trip the breaker while a burst is in flight: every request sent after
/// the trip is refused, and the upstream sees exactly the requests that
/// succeeded.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn tripping_the_breaker_mid_burst_stops_every_later_request() {
    let dir = tempfile::tempdir().unwrap();
    let hits = Arc::new(AtomicU64::new(0));
    let up = counting_upstream(hits.clone()).await;

    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    );
    broker.try_register(policy(&up)).await.unwrap();
    let breaker = broker.breaker();
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });
    let url = format!("http://{}/egress/127.0.0.1:{}/v1/messages", addr, up.port());

    // Senders run continuously; each records whether the breaker was
    // already tripped when it sent, and the status it got.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut senders = Vec::new();
    for _ in 0..16 {
        let (url, breaker, stop) = (url.clone(), breaker.clone(), stop.clone());
        senders.push(tokio::spawn(async move {
            let client = reqwest::Client::new();
            let mut results = Vec::new();
            while !stop.load(Ordering::SeqCst) {
                let tripped_before = breaker.load(Ordering::SeqCst);
                let status = client.post(&url).body("{}").send().await.unwrap().status();
                results.push((tripped_before, status.as_u16()));
            }
            results
        }));
    }
    while hits.load(Ordering::SeqCst) < 50 {
        tokio::task::yield_now().await;
    }
    breaker.store(true, Ordering::SeqCst);
    let hits_at_trip = hits.load(Ordering::SeqCst);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    stop.store(true, Ordering::SeqCst);

    let mut ok = 0u64;
    let mut after_trip = 0;
    for sender in senders {
        for (tripped_before, status) in sender.await.unwrap() {
            if tripped_before {
                after_trip += 1;
                assert_eq!(status, 503, "a request sent after the trip was not refused");
            }
            if status == 200 {
                ok += 1;
            }
        }
    }
    let upstream_hits = hits.load(Ordering::SeqCst);
    assert!(after_trip > 0, "no request was sent after the trip");
    assert!(ok >= 50);
    // Requests already past the gate when the breaker tripped may finish;
    // nothing else reaches the upstream.
    assert_eq!(upstream_hits, ok, "a refused request reached the upstream");
    assert!(
        upstream_hits <= hits_at_trip + 16,
        "{upstream_hits} > {hits_at_trip} + 16 in flight"
    );
    assert!(breaker.load(Ordering::SeqCst));
}

/// INVARIANT: with auth on, an unauthenticated request must NEVER reach the
/// upstream, even under heavy concurrency mixed with valid requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn unauthenticated_requests_never_reach_upstream_under_load() {
    let dir = tempfile::tempdir().unwrap();
    let hits = Arc::new(AtomicU64::new(0));
    let up = counting_upstream(hits.clone()).await;

    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    )
    .with_auth_token(Some("s3cret".into()));
    broker.try_register(policy(&up)).await.unwrap();
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });

    let url = format!("http://{}/egress/127.0.0.1:{}/v1/messages", addr, up.port());

    // Half the burst authenticated, half not, interleaved.
    let authed_ok = Arc::new(AtomicU64::new(0));
    let unauthed_401 = Arc::new(AtomicU64::new(0));
    let mut handles = Vec::new();
    for i in 0..100 {
        let u = url.clone();
        let authed_ok = authed_ok.clone();
        let unauthed_401 = unauthed_401.clone();
        let with_token = i % 2 == 0;
        handles.push(tokio::spawn(async move {
            let c = reqwest::Client::new();
            let mut req = c.post(&u).body("{}");
            if with_token {
                req = req.header("authorization", "Bearer s3cret");
            }
            if let Ok(r) = req.send().await {
                let st = r.status().as_u16();
                let _ = r.bytes().await;
                if with_token && st == 200 {
                    authed_ok.fetch_add(1, Ordering::SeqCst);
                }
                if !with_token && st == 401 {
                    unauthed_401.fetch_add(1, Ordering::SeqCst);
                }
            }
        }));
    }
    for h in handles {
        let _ = h.await;
    }

    let authed = authed_ok.load(Ordering::SeqCst);
    let rejected = unauthed_401.load(Ordering::SeqCst);
    let upstream_hits = hits.load(Ordering::SeqCst);
    eprintln!(
        "STRESS auth: authed_200={authed} unauthed_401={rejected} upstream_hits={upstream_hits}"
    );

    // All 50 unauthenticated ones must have been rejected.
    assert_eq!(rejected, 50, "some unauthenticated requests were not 401");
    // CRITICAL: upstream arrivals must equal the authenticated successes
    // exactly — no unauthenticated request slipped through under load.
    assert_eq!(
        upstream_hits, authed,
        "upstream saw {upstream_hits} requests but only {authed} were authenticated \
         successes — an unauthenticated request reached upstream"
    );
}
