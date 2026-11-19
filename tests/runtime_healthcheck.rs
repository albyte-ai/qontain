//! Readiness of depended-upon agents (`src/runtime/healthcheck.rs`).

#[path = "common/runtime.rs"]
mod runtime_fixtures;

use qontain::runtime::healthcheck::{health_url, wait_for_healthy, wait_for_port, wait_ready};
use qontain::spec::ComposeSpec;
use rstest::rstest;
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

const POLL: Duration = Duration::from_millis(20);
const PATIENT: Duration = Duration::from_secs(5);
const IMPATIENT: Duration = Duration::from_millis(200);

/// Serve `/health`, answering with the status `answer` gives for the n-th
/// request (from 0), after `delay`. Returns the port and the request count.
async fn health_server(
    delay: Duration,
    answer: fn(u32) -> u16,
) -> (u16, Arc<AtomicU32>, tokio::task::JoinHandle<()>) {
    runtime_fixtures::trace_everything();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicU32::new(0));
    let counter = hits.clone();
    let app = axum::Router::new().route(
        "/health",
        axum::routing::get(move || {
            let n = counter.fetch_add(1, Ordering::SeqCst);
            async move {
                tokio::time::sleep(delay).await;
                axum::http::StatusCode::from_u16(answer(n)).unwrap()
            }
        }),
    );
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (port, hits, server)
}

fn url(port: u16) -> String {
    format!("http://127.0.0.1:{port}/health")
}

#[tokio::test]
async fn a_listening_port_is_ready() {
    runtime_fixtures::trace_everything();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    wait_for_port("127.0.0.1", port, PATIENT, POLL)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_port_that_comes_up_late_is_waited_for() {
    runtime_fixtures::trace_everything();
    let port = runtime_fixtures::free_port();
    let (bound_tx, bound_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        tokio::time::sleep(POLL * 5).await;
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .unwrap();
        let _ = bound_tx.send(());
        let _ = listener.accept().await;
    });
    wait_for_port("127.0.0.1", port, PATIENT, POLL)
        .await
        .unwrap();
    assert!(bound_rx.await.is_ok(), "ready before the port was bound");
    server.abort();
}

#[tokio::test]
async fn a_port_nothing_listens_on_times_out() {
    runtime_fixtures::trace_everything();
    let port = runtime_fixtures::free_port();
    let started = Instant::now();
    let err = wait_for_port("127.0.0.1", port, IMPATIENT, POLL)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("timed out"), "{err}");
    assert!(started.elapsed() < PATIENT);
}

#[tokio::test]
async fn a_wait_that_would_end_past_the_deadline_gives_up_without_sleeping() {
    let port = runtime_fixtures::free_port();
    let started = Instant::now();
    let err = wait_for_port("127.0.0.1", port, IMPATIENT, PATIENT)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("timed out"), "{err}");
    assert!(started.elapsed() < PATIENT);
}

#[rstest]
#[case::at_once(|_| 200, 1)]
#[case::after_two_failures(|n| if n < 2 { 500 } else { 204 }, 3)]
#[tokio::test]
async fn an_endpoint_is_healthy_once_it_answers_2xx(
    #[case] answer: fn(u32) -> u16,
    #[case] requests: u32,
) {
    let (port, hits, server) = health_server(Duration::ZERO, answer).await;
    wait_for_healthy(&url(port), PATIENT, POLL, PATIENT)
        .await
        .unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), requests);
    server.abort();
}

#[rstest]
#[case::never_healthy(Some((|_| 503) as fn(u32) -> u16))]
#[case::unreachable(None)]
#[tokio::test]
async fn an_endpoint_that_never_becomes_healthy_times_out(#[case] answer: Option<fn(u32) -> u16>) {
    let (port, server) = match answer {
        Some(answer) => {
            let (port, _, server) = health_server(Duration::ZERO, answer).await;
            (port, Some(server))
        }
        None => (runtime_fixtures::free_port(), None),
    };
    let err = wait_for_healthy(&url(port), IMPATIENT, POLL, PATIENT)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("timed out"), "{err}");
    if let Some(server) = server {
        server.abort();
    }
}

/// A slow endpoint is healthy as long as it answers within the request
/// timeout, however short the polling interval.
#[tokio::test]
async fn each_health_request_gets_the_request_timeout() {
    let slow = Duration::from_millis(300);
    let (port, _, server) = health_server(slow, |_| 200).await;
    wait_for_healthy(&url(port), PATIENT, POLL, slow * 3)
        .await
        .unwrap();
    let err = wait_for_healthy(&url(port), slow * 2, POLL, slow / 3)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("timed out"), "{err}");
    server.abort();
}

#[rstest]
#[case::a_path_on_the_first_published_port(
    "/health",
    Some(18300),
    Some("http://127.0.0.1:18300/health")
)]
#[case::a_full_url(
    "http://localhost:9000/ready",
    Some(18300),
    Some("http://localhost:9000/ready")
)]
#[case::a_full_url_without_ports(
    "http://localhost:9000/ready",
    None,
    Some("http://localhost:9000/ready")
)]
#[case::a_path_without_a_port("/health", None, None)]
fn health_endpoints_resolve_to_where_the_host_reaches_the_agent(
    #[case] endpoint: &str,
    #[case] port: Option<u16>,
    #[case] expected: Option<&str>,
) {
    match (health_url(endpoint, port), expected) {
        (Ok(url), Some(expected)) => assert_eq!(url, expected),
        (Err(e), None) => assert!(e.to_string().contains("publishes no port"), "{e}"),
        (got, expected) => panic!("{got:?}, expected {expected:?}"),
    }
}

fn compose(yaml: &str) -> ComposeSpec {
    ComposeSpec::parse(yaml).unwrap()
}

#[rstest]
#[case::nothing_depends_on_it(&[])]
#[case::it_publishes_no_port(&["upstream"])]
#[tokio::test]
async fn an_agent_is_ready_at_once_when_nothing_waits_for_its_port(#[case] depended: &[&str]) {
    let ports = if depended.is_empty() {
        format!("    ports: [\"{}:8080\"]\n", runtime_fixtures::free_port())
    } else {
        String::new()
    };
    let compose = compose(&format!(
        "agents:\n  upstream:\n    image: u\n{ports}  down:\n    image: d\n    depends_on: [upstream]\n"
    ));
    let deps: HashSet<&str> = depended.iter().copied().collect();
    let started = Instant::now();
    wait_ready("upstream", &compose.agents["upstream"], &deps)
        .await
        .unwrap();
    assert!(started.elapsed() < IMPATIENT, "{:?}", started.elapsed());
}

#[tokio::test]
async fn a_depended_upon_agent_is_ready_once_its_first_port_accepts() {
    runtime_fixtures::trace_everything();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let compose = compose(&format!(
        "agents:\n  upstream:\n    image: u\n    ports: [\"{port}:8080\"]\n  downstream:\n    \
         image: d\n    depends_on: [upstream]\n"
    ));
    wait_ready(
        "upstream",
        &compose.agents["upstream"],
        &HashSet::from(["upstream"]),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn an_explicit_healthcheck_is_waited_for_on_the_published_port() {
    let (port, hits, server) = health_server(Duration::ZERO, |_| 200).await;
    let compose = compose(&format!(
        "agents:\n  checked:\n    image: c\n    ports: [\"{port}:8080\"]\n    healthcheck:\n      \
         endpoint: /health\n      interval_secs: 1\n      start_period_secs: 5\n"
    ));
    wait_ready("checked", &compose.agents["checked"], &HashSet::new())
        .await
        .unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    server.abort();
}

#[tokio::test]
async fn an_explicit_healthcheck_that_never_passes_fails_the_start() {
    runtime_fixtures::trace_everything();
    let port = runtime_fixtures::free_port();
    let compose = compose(&format!(
        "agents:\n  sick:\n    image: s\n    healthcheck:\n      endpoint: http://127.0.0.1:{port}/health\n      \
         interval_secs: 1\n      start_period_secs: 1\n"
    ));
    let err = wait_ready("sick", &compose.agents["sick"], &HashSet::new())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("timed out"), "{err}");
}

#[tokio::test]
async fn a_healthcheck_path_without_a_published_port_is_an_error() {
    let compose =
        compose("agents:\n  portless:\n    image: p\n    healthcheck:\n      endpoint: /health\n");
    let err = wait_ready("portless", &compose.agents["portless"], &HashSet::new())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("publishes no port"), "{err}");
}
