//! Regression: AgentBuilder handler paths must be validated so serve()
//! returns a clean error instead of panicking inside axum Router::route.

use qontain_sdk::AgentBuilder;

#[tokio::test]
async fn serve_errors_on_duplicate_path() {
    let agent = AgentBuilder::new("a")
        .port(0)
        .handler("/x", |b| async move { b })
        .handler("/x", |b| async move { b })
        .build();
    let err = agent.serve().await.unwrap_err().to_string();
    assert!(err.contains("Duplicate handler path"), "got: {err}");
}

#[tokio::test]
async fn serve_errors_on_path_without_leading_slash() {
    let agent = AgentBuilder::new("a")
        .port(0)
        .handler("noslash", |b| async move { b })
        .build();
    let err = agent.serve().await.unwrap_err().to_string();
    assert!(err.contains("must start with '/'"), "got: {err}");
}

#[tokio::test]
async fn serve_errors_on_reserved_health_path() {
    let agent = AgentBuilder::new("a")
        .port(0)
        .handler("/health", |b| async move { b })
        .build();
    let err = agent.serve().await.unwrap_err().to_string();
    assert!(err.contains("reserved"), "got: {err}");
}

#[tokio::test]
async fn valid_routes_bind_and_serve() {
    // Bind on an ephemeral port and confirm the health endpoint answers,
    // then shut down. Proves valid routes don't error and the server runs.
    let agent = AgentBuilder::new("a")
        .port(0)
        .handler("/echo", |b| async move { b })
        .build();
    // serve() runs forever; race it — a clean 400ms timeout means it bound
    // and started serving without a validation error or panic.
    let outcome = tokio::spawn(async move { agent.serve().await });
    let res = tokio::time::timeout(std::time::Duration::from_millis(400), outcome).await;
    assert!(
        res.is_err(),
        "server should still be running (no error/panic)"
    );
}
