use qontain::runtime::healthcheck::{wait_for_healthy, wait_for_port};
use std::time::Duration;

const FAST: Duration = Duration::from_millis(20);

#[tokio::test]
async fn wait_for_port_succeeds_when_listening() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    // Keep the listener alive while we probe it
    let result = wait_for_port("127.0.0.1", port, Duration::from_secs(5), FAST).await;
    drop(listener);
    assert!(result.is_ok());
}

#[tokio::test]
async fn wait_for_port_times_out_when_nothing_listens() {
    // Bind then immediately drop to get a port that is very likely free
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let result = wait_for_port("127.0.0.1", port, Duration::from_millis(200), FAST).await;
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(msg.contains("timed out"), "unexpected error: {msg}");
}

#[tokio::test]
async fn wait_for_port_succeeds_when_port_comes_up_late() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    // Start listening only after a delay, wait_for_port should retry until then
    let server = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .unwrap();
        // Hold it open long enough for the probe to connect
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        drop(listener);
    });

    let result = wait_for_port("127.0.0.1", port, Duration::from_secs(5), FAST).await;
    assert!(result.is_ok());
    server.abort();
}

#[tokio::test]
async fn wait_for_healthy_succeeds_on_200() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
        let app = axum::Router::new().route("/health", axum::routing::get(|| async { "ok" }));
        axum::serve(listener, app).await.unwrap();
    });

    let endpoint = format!("http://127.0.0.1:{port}/health");
    let result = wait_for_healthy(&endpoint, 5, 1, 1).await;
    assert!(result.is_ok());
    server.abort();
}

#[tokio::test]
async fn wait_for_healthy_times_out_on_unreachable_endpoint() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let endpoint = format!("http://127.0.0.1:{port}/health");
    let result = wait_for_healthy(&endpoint, 1, 1, 1).await;
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("timed out"));
}

#[tokio::test]
async fn wait_for_healthy_retries_past_500_responses() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    // Return 500 for the first two requests, then 200
    let hits = Arc::new(AtomicU32::new(0));
    let hits_clone = hits.clone();
    let server = tokio::spawn(async move {
        let app = axum::Router::new().route(
            "/health",
            axum::routing::get(move || {
                let hits = hits_clone.clone();
                async move {
                    if hits.fetch_add(1, Ordering::SeqCst) < 2 {
                        (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "starting")
                    } else {
                        (axum::http::StatusCode::OK, "ok")
                    }
                }
            }),
        );
        axum::serve(listener, app).await.unwrap();
    });

    let endpoint = format!("http://127.0.0.1:{port}/health");
    let result = wait_for_healthy(&endpoint, 10, 1, 1).await;
    assert!(result.is_ok());
    assert!(hits.load(Ordering::SeqCst) >= 3);
    server.abort();
}

/// A slow endpoint is healthy as long as it answers within `timeout_secs`,
/// however short the polling interval.
#[tokio::test]
async fn each_health_request_gets_the_healthcheck_timeout() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let app = axum::Router::new().route(
            "/health",
            axum::routing::get(|| async {
                tokio::time::sleep(Duration::from_millis(1500)).await;
                "ok"
            }),
        );
        axum::serve(listener, app).await.unwrap();
    });
    let endpoint = format!("http://127.0.0.1:{port}/health");

    assert!(wait_for_healthy(&endpoint, 4, 1, 3).await.is_ok());
    let err = wait_for_healthy(&endpoint, 3, 1, 1).await.unwrap_err();
    assert!(err.to_string().contains("timed out"), "{err}");
    server.abort();
}
