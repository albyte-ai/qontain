//! Concurrency stress regression: the broker's gates (auth, circuit
//! breaker) must hold under load, not just in single-request tests.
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
    }
}

/// INVARIANT: once the breaker is tripped, NO further request may reach the
/// upstream. Trip it mid-burst and compare upstream arrivals against the
/// number of 200s the clients actually observed.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn no_request_reaches_upstream_after_breaker_trips() {
    let dir = tempfile::tempdir().unwrap();
    let hits = Arc::new(AtomicU64::new(0));
    let up = counting_upstream(hits.clone()).await;

    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    );
    broker.register(policy(&up)).await;
    let breaker = broker.breaker();
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });

    let url = format!("http://{}/egress/127.0.0.1:{}/v1/messages", addr, up.port());

    // Fire a sustained burst; trip the breaker partway through.
    // Two deterministic waves around the trip, so the test isn't a race
    // against a sleep: wave 1 (breaker closed) should mostly succeed, wave 2
    // (breaker tripped) must be entirely denied and add ZERO upstream hits.
    let ok = Arc::new(AtomicU64::new(0));
    let denied = Arc::new(AtomicU64::new(0));

    let burst = |n: usize, url: String, ok: Arc<AtomicU64>, denied: Arc<AtomicU64>| async move {
        let mut handles = Vec::new();
        for _ in 0..n {
            let u = url.clone();
            let ok = ok.clone();
            let denied = denied.clone();
            handles.push(tokio::spawn(async move {
                let c = reqwest::Client::new();
                if let Ok(r) = c.post(&u).body("{}").send().await {
                    let st = r.status().as_u16();
                    let _ = r.bytes().await; // drain so metering completes
                    match st {
                        200 => ok.fetch_add(1, Ordering::SeqCst),
                        503 => denied.fetch_add(1, Ordering::SeqCst),
                        _ => 0,
                    };
                }
            }));
        }
        for h in handles {
            let _ = h.await;
        }
    };

    // --- Wave 1: breaker closed ---
    burst(60, url.clone(), ok.clone(), denied.clone()).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let hits_after_wave1 = hits.load(Ordering::SeqCst);
    let ok_after_wave1 = ok.load(Ordering::SeqCst);
    assert!(ok_after_wave1 > 0, "wave 1 should have succeeded");

    // --- Trip, then Wave 2: breaker open ---
    breaker.store(true, Ordering::SeqCst);
    burst(60, url.clone(), ok.clone(), denied.clone()).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    // Nothing from wave 2 may have reached the upstream.
    let hits_after_wave2 = hits.load(Ordering::SeqCst);
    assert_eq!(
        hits_after_wave2, hits_after_wave1,
        "requests reached the upstream AFTER the breaker tripped \
         ({hits_after_wave1} -> {hits_after_wave2})"
    );
    // And no wave-2 request reported success.
    assert_eq!(
        ok.load(Ordering::SeqCst),
        ok_after_wave1,
        "a request succeeded after the breaker tripped"
    );

    let observed_ok = ok.load(Ordering::SeqCst);
    let observed_denied = denied.load(Ordering::SeqCst);
    let upstream_hits = hits.load(Ordering::SeqCst);

    eprintln!(
        "STRESS breaker: 200s={observed_ok} 503s={observed_denied} upstream_hits={upstream_hits}"
    );

    // The breaker definitely tripped, so some requests must have been denied.
    assert!(observed_denied > 0, "breaker never denied anything");
    // CRITICAL: the upstream must never have been hit more times than the
    // clients got 200s. A greater count means a request was forwarded and
    // then reported as denied — i.e. the gate leaked real spend.
    assert!(
        upstream_hits <= observed_ok,
        "upstream hit {upstream_hits} times but only {observed_ok} succeeded — \
         requests leaked upstream past the breaker"
    );
    // And the breaker stays tripped afterwards.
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
    broker.register(policy(&up)).await;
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
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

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
