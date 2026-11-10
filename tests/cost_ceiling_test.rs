//! The aggregate cost ceiling (`max_total_cost_usd`) is enforced at
//! admission: a concurrent burst across agents commits no more than the
//! ceiling plus what in-flight requests overran their estimates by, and the
//! request that would pass it trips the breaker.

use qontain::network::broker::{AgentPolicy, EgressBroker};
use qontain::spec::Budget;
use qontain::state::usage::UsageStore;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const CONTROL: &str = "ceiling-control-token";
/// claude-sonnet-4-5, dollars per token.
const INPUT: f64 = 3.0 / 1e6;
const OUTPUT: f64 = 15.0 / 1e6;

/// Bills half again the input the broker estimates (body / 4) and
/// `output` output tokens, or the request's whole `max_tokens` if None.
/// Counts what it billed, in micro-dollars.
async fn upstream(output: Option<u64>) -> (SocketAddr, Arc<AtomicU64>) {
    let billed = Arc::new(AtomicU64::new(0));
    let counter = billed.clone();
    let app = axum::Router::new().route(
        "/v1/messages",
        axum::routing::post(move |body: axum::body::Bytes| {
            let billed = counter.clone();
            async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let output = output.unwrap_or_else(|| request["max_tokens"].as_u64().unwrap());
                let input = body.len() as u64 / 4 * 3 / 2;
                let cost = input as f64 * INPUT + output as f64 * OUTPUT;
                billed.fetch_add((cost * 1e6).round() as u64, Ordering::SeqCst);
                (
                    [("content-type", "application/json")],
                    format!(
                        r#"{{"model":"claude-sonnet-4-5","usage":{{"input_tokens":{input},"output_tokens":{output}}}}}"#
                    ),
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (addr, billed)
}

/// A broker with a cost ceiling over agents `a` (127.0.0.1, at most
/// `cap_a` in flight) and `b` (127.0.0.2, no budget).
async fn broker(
    usage: &std::path::Path,
    upstream: SocketAddr,
    ceiling: f64,
    cap_a: u32,
) -> SocketAddr {
    let broker = EgressBroker::new_insecure_for_tests(UsageStore::with_path(usage.into()).unwrap())
        .with_control_token(Some(CONTROL.into()))
        .with_cost_ceiling(["a", "b"], ceiling);
    let allowed = vec![format!("127.0.0.1:{}", upstream.port())];
    for (name, ip, budget) in [
        (
            "a",
            "127.0.0.1",
            Some(Budget {
                max_concurrent_requests: Some(cap_a),
                ..Budget::default()
            }),
        ),
        ("b", "127.0.0.2", None),
    ] {
        broker
            .try_register(AgentPolicy {
                agent_name: name.into(),
                source_ips: vec![ip.into()],
                allowed_hosts: allowed.clone(),
                budget,
                ..Default::default()
            })
            .await
            .unwrap();
    }
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });
    addr
}

fn client(source: &str) -> reqwest::Client {
    reqwest::Client::builder()
        .local_address(source.parse::<IpAddr>().unwrap())
        .build()
        .unwrap()
}

fn body(max_tokens: u64, pad: usize) -> String {
    format!(
        r#"{{"model":"claude-sonnet-4-5","max_tokens":{max_tokens},"pad":"{}"}}"#,
        "x".repeat(pad)
    )
}

async fn send(client: &reqwest::Client, url: &str, body: String) -> (u16, String) {
    let r = client.post(url).body(body).send().await.unwrap();
    let status = r.status().as_u16();
    (status, r.text().await.unwrap_or_default())
}

async fn breaker(addr: SocketAddr) -> bool {
    let r: serde_json::Value = reqwest::get(format!("http://{addr}/control/breaker"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    r["tripped"].as_bool().unwrap()
}

async fn set_breaker(addr: SocketAddr, token: &str, tripped: bool) -> u16 {
    reqwest::Client::new()
        .post(format!("http://{addr}/control/breaker"))
        .bearer_auth(token)
        .body(format!(r#"{{"tripped":{tripped}}}"#))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_concurrent_burst_across_agents_stays_within_the_ceiling_and_bound() {
    let dir = tempfile::tempdir().unwrap();
    let usage = dir.path().join("usage.json");
    let (up, billed) = upstream(None).await;
    let ceiling = 0.05;
    let cap_a = 4;
    let addr = broker(&usage, up, ceiling, cap_a).await;
    let url = format!("http://{addr}/egress/127.0.0.1:{}/v1/messages", up.port());

    let max_pad = 1200;
    let mut workers = Vec::new();
    for w in 0..64usize {
        let (url, source) = (
            url.clone(),
            if w % 2 == 0 { "127.0.0.1" } else { "127.0.0.2" },
        );
        workers.push(tokio::spawn(async move {
            let client = client(source);
            let mut seen = Vec::new();
            for i in 0..500 {
                let pad = 400 + (w * 37 + i * 11) % (max_pad - 400);
                let (status, text) = send(&client, &url, body(200, pad)).await;
                seen.push(status);
                if status == 503 {
                    assert!(text.contains("circuit breaker tripped"), "{text}");
                    break;
                }
                if status != 200 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
            seen
        }));
    }
    let mut statuses = std::collections::BTreeMap::<u16, usize>::new();
    for w in workers {
        for status in w.await.unwrap() {
            *statuses.entry(status).or_default() += 1;
        }
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    let store = UsageStore::with_path(usage).unwrap();
    let committed = store.get("a").unwrap().cost_usd + store.get("b").unwrap().cost_usd;
    let billed = billed.load(Ordering::SeqCst) as f64 / 1e6;
    // A request is estimated at body/4 input tokens and billed half again
    // that; the body is at most max_pad + 60 bytes.
    let max_overrun = ((max_pad + 60) / 4 / 2) as f64 * INPUT;
    let bound = f64::from(cap_a + 16) * max_overrun;
    eprintln!(
        "statuses {statuses:?}: committed {committed} billed {billed} ceiling {ceiling} bound {bound}"
    );
    assert!(
        committed <= ceiling + bound,
        "committed {committed} > ceiling {ceiling} + bound {bound}"
    );
    assert!(
        (billed - committed).abs() < 1e-4,
        "billed {billed}, committed {committed}"
    );
    assert!(
        committed >= ceiling * 0.8,
        "only {committed} of {ceiling} spent"
    );
    assert!(
        statuses.get(&503).copied().unwrap_or(0) >= 64,
        "{statuses:?}"
    );
    assert!(breaker(addr).await);
    let (status, text) = send(&client("127.0.0.2"), &url, body(1, 10)).await;
    assert_eq!(status, 503, "{text}");
    assert!(text.contains("circuit breaker tripped"), "{text}");
}

#[tokio::test]
async fn the_request_that_would_pass_the_ceiling_trips_it_and_a_reset_reopens() {
    let dir = tempfile::tempdir().unwrap();
    let usage = dir.path().join("usage.json");
    // Bills 10 output tokens, far below the estimates.
    let (up, _) = upstream(Some(10)).await;
    let addr = broker(&usage, up, 0.025, 4).await;
    let url = format!("http://{addr}/egress/127.0.0.1:{}/v1/messages", up.port());
    let a = client("127.0.0.1");

    // Estimated at about $0.015 each.
    assert_eq!(send(&a, &url, body(1000, 10)).await.0, 200);
    assert_eq!(send(&a, &url, body(1000, 10)).await.0, 200);
    assert!(!breaker(addr).await);
    // About $0.03: committed spend plus this estimate passes $0.025.
    let (status, text) = send(&a, &url, body(2000, 10)).await;
    assert_eq!(status, 503, "{text}");
    assert!(text.contains("circuit breaker tripped"), "{text}");
    assert!(breaker(addr).await);
    assert_eq!(send(&client("127.0.0.2"), &url, body(1, 10)).await.0, 503);

    assert_eq!(set_breaker(addr, "wrong", false).await, 403);
    assert!(breaker(addr).await);
    assert_eq!(set_breaker(addr, CONTROL, false).await, 200);
    assert!(!breaker(addr).await);
    assert_eq!(send(&client("127.0.0.2"), &url, body(100, 10)).await.0, 200);
    assert_eq!(send(&a, &url, body(2000, 10)).await.0, 503);
    assert!(breaker(addr).await, "the ceiling trips again");
}
