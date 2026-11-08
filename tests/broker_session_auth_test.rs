//! The run and compose broker honours QONTAIN_BROKER_TOKEN, guards
//! QONTAIN_BROKER_BIND and enforces a compose cost ceiling. Its own test
//! binary with a single test, because it sets process-wide variables.

use qontain::runtime::broker_session::BrokerSession;
use qontain::spec::ComposeSpec;
use std::sync::atomic::Ordering;

#[tokio::test]
async fn the_run_broker_takes_the_token_bind_guard_and_cost_ceiling() {
    let home = tempfile::tempdir().unwrap();
    // SAFETY: the only test in this binary, so no other thread reads these.
    unsafe {
        std::env::set_var("HOME", home.path());
        std::env::remove_var("QONTAIN_MOCK_RUNTIME");
        std::env::remove_var("QONTAIN_BROKER_TOKEN");
        std::env::set_var("QONTAIN_BROKER_BIND", "0.0.0.0");
    }
    let err = BrokerSession::start_for_run().await.err().unwrap();
    let err = format!("{err:#}");
    assert!(
        err.contains("QONTAIN_BROKER_TOKEN") && err.contains("QONTAIN_BROKER_BIND"),
        "{err}"
    );
    unsafe { std::env::set_var("QONTAIN_BROKER_BIND", "not-an-ip") };
    let err = BrokerSession::start_for_run().await.err().unwrap();
    assert!(format!("{err:#}").contains("not-an-ip"), "{err:#}");
    unsafe {
        std::env::remove_var("QONTAIN_BROKER_BIND");
        std::env::set_var("QONTAIN_BROKER_TOKEN", "s3cret");
    }

    let session = BrokerSession::start_for_run().await.unwrap();
    assert_eq!(session.handle().token.as_deref(), Some("s3cret"));
    let url = format!(
        "http://127.0.0.1:{}/egress/api.anthropic.com/v1/messages",
        session.port()
    );
    let client = reqwest::Client::new();
    let status = |req: reqwest::RequestBuilder| async move { req.send().await.unwrap().status() };
    assert_eq!(status(client.post(&url)).await, 401);
    assert_eq!(
        status(client.post(&url).header("x-qontain-token", "wrong")).await,
        401
    );
    // Past authentication, the unattributed request is refused for another
    // reason.
    let accepted = status(client.post(&url).header("x-qontain-token", "s3cret")).await;
    assert_ne!(accepted, 401);
    drop(session);

    // With a token, a public bind is allowed.
    unsafe { std::env::set_var("QONTAIN_BROKER_BIND", "0.0.0.0") };
    let session = BrokerSession::start_for_run().await.unwrap();
    drop(session);
    unsafe {
        std::env::remove_var("QONTAIN_BROKER_BIND");
        std::env::remove_var("QONTAIN_BROKER_TOKEN");
    }

    let compose = ComposeSpec::parse(
        "max_total_cost_usd: 1.0\nagents:\n  a:\n    image: a\n  b:\n    image: b\n",
    )
    .unwrap();
    let session = BrokerSession::start(&compose, None).await.unwrap();
    assert_eq!(session.handle().token, None);
    let breaker = session.broker().breaker();
    let usage = qontain::state::usage::UsageStore::new().unwrap();
    usage.record("a", 0, 0, 0.6, 0, 0).unwrap();
    usage.record("b", 0, 0, 0.5, 0, 0).unwrap();
    usage.record("outsider", 0, 0, 100.0, 0, 0).unwrap();
    usage.flush().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !breaker.load(Ordering::Relaxed) {
        assert!(
            std::time::Instant::now() < deadline,
            "the cost ceiling never tripped the breaker"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}
