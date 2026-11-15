//! What a budgeted agent has in flight: its concurrent egress requests are
//! capped, and a long response keeps its reservation until it is metered.

mod common {
    pub mod network;
    pub mod provider_broker;
}

use common::network::{AGENT, wait_until};
use common::provider_broker::{ANTHROPIC, Answer, ProviderBroker, Setup, budget};
use qontain::state::usage::UsageStore;
use std::sync::Arc;
use std::time::Duration;

/// The pause between the slow stream's five events, so it lasts about
/// 1.2s.
const STREAM_GAP: Duration = Duration::from_millis(300);

/// A claude-haiku-4-5 stream of 10 input and 10 output tokens, its events
/// `STREAM_GAP` apart.
fn slow_stream(path: &str) -> Answer {
    if path != "/v1/messages" {
        return Answer::json("{}");
    }
    let ping = "event: ping\ndata: {\"type\":\"ping\"}\n\n".to_string();
    Answer::chunked(
        "text/event-stream",
        vec![
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-haiku-4-5\",\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n".into(),
            ping.clone(),
            ping.clone(),
            ping,
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":10}}\n\n".into(),
        ],
        STREAM_GAP,
    )
}

#[tokio::test]
async fn in_flight_requests_are_capped_per_agent() {
    let b = Arc::new(
        ProviderBroker::start(
            Setup {
                budget: Some(budget("max_cost_usd: 100\nmax_concurrent_requests: 2")),
                ..Setup::default()
            },
            slow_stream,
        )
        .await,
    );
    let body = r#"{"model":"claude-haiku-4-5","max_tokens":10}"#;
    let running: Vec<_> = (0..2)
        .map(|_| {
            let b = b.clone();
            tokio::spawn(async move { b.post(ANTHROPIC, "v1/messages", body).await })
        })
        .collect();
    wait_until("both requests reach the upstream", || {
        b.upstream.hits() == 2
    })
    .await;

    let (status, text) = b.post(ANTHROPIC, "v1/messages", body).await;
    assert_eq!(status, 429, "{text}");
    assert!(text.contains("max_concurrent_requests"), "{text}");
    let denied = b.broker.events().pop().expect("a denial event");
    assert_eq!(denied.detail["reason"], "concurrency_limit");
    assert_eq!(
        b.upstream.hits(),
        2,
        "the refused request reached the upstream"
    );

    for request in running {
        assert_eq!(request.await.expect("request task").0, 200);
    }
    let (status, _) = b.post(ANTHROPIC, "v1/messages", body).await;
    assert_eq!(status, 200, "a finished request must free its slot");
    assert_eq!(b.upstream.hits(), 3);
}

/// Shorter than the slow stream, so its reservation would lapse unless
/// refreshed.
const RESERVATION_TTL: Duration = Duration::from_millis(300);
/// Long enough into the stream for an unrefreshed reservation to expire.
const PAST_THE_TTL: Duration = Duration::from_millis(800);

#[tokio::test]
async fn a_streaming_response_keeps_its_reservation_past_the_ttl() {
    let b = Arc::new(
        ProviderBroker::start(
            Setup {
                budget: Some(budget("max_tokens: 6000")),
                reservation_ttl: Some(RESERVATION_TTL),
                ..Setup::default()
            },
            slow_stream,
        )
        .await,
    );
    // Estimated at about 4000 tokens: two do not fit 6000.
    let body = r#"{"model":"claude-haiku-4-5","max_tokens":4000}"#;
    let first = {
        let b = b.clone();
        tokio::spawn(async move { b.post(ANTHROPIC, "v1/messages", body).await })
    };
    wait_until("the stream starts", || b.upstream.hits() == 1).await;
    tokio::time::sleep(PAST_THE_TTL).await;

    let store = UsageStore::with_path(b.broker.files.usage_path.clone()).expect("open the ledger");
    assert_eq!(
        store.reservation_count(AGENT),
        1,
        "the reservation expired while its stream was still running"
    );
    let (status, text) = b.post(ANTHROPIC, "v1/messages", body).await;
    assert_eq!(
        status, 429,
        "a second estimate was admitted while the first stream held its reservation: {text}"
    );
    assert_eq!(b.upstream.hits(), 1);

    assert_eq!(first.await.expect("request task").0, 200);
    assert_eq!(store.reservation_count(AGENT), 0);
    assert_eq!(b.broker.usage(AGENT).total_tokens(), 20);
    let (status, _) = b.post(ANTHROPIC, "v1/messages", body).await;
    assert_eq!(status, 200);
}
