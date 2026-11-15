//! `/egress/{host}/{path}` (src/network/broker/egress.rs): relaying an
//! allowed request, metering its response, and recording it.

mod common {
    pub mod budget_stores;
    pub mod logs;
    pub mod network;
    pub mod refused_connections;
    pub mod streaming_upstreams;
    pub mod upstreams;
}

use axum::body::{Body, Bytes};
use axum::http::StatusCode;
use common::budget_stores::{Refusal, RefusingBudgets, STORE_ERROR};
use common::network::{
    AGENT, BrokerFiles, RunningBroker, loopback_policy, serve_broker, serve_upstream,
    upstream_host, wait_until,
};
use common::refused_connections::RefusingPort;
use common::streaming_upstreams::{End, Streamed, streaming_upstream};
use common::upstreams::{RecordingUpstream, Reply};
use futures_util::StreamExt;
use qontain::network::broker::{AgentPolicy, EgressBroker};
use qontain::spec::Budget;
use qontain::state::events::{EventKind, EventLog, Outcome};
use qontain::state::usage::UsageStore;
use rstest::rstest;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

const INPUT_TOKENS: u64 = 600;
const OUTPUT_TOKENS: u64 = 400;
/// The flight recorder keeps at most this much of a body.
const RECORDED_BODY_CAP: usize = 256 * 1024;
const HUGE_BODY_BYTES: usize = 1024 * 1024;
const SSE_CHUNKS: [&str; 3] = ["data: chunk0\n\n", "data: chunk1\n\n", "data: chunk2\n\n"];
/// How long the first streamed chunk may take to come through the broker.
const FIRST_CHUNK_DEADLINE: Duration = Duration::from_secs(5);
/// Allowed by `egress_host` but refused by the URL parser: an IPv4 address
/// has at most four parts.
const UNPARSABLE_HOST: &str = "1.2.3.4.5";
const TOKENS_PER_MINUTE: u64 = 5000;
/// A generation request: the broker estimates it at its body's length / 4
/// input tokens and [`GENERATION_MAX_TOKENS`] output tokens.
const GENERATION: &str = r#"{"model":"claude-haiku-4-5","max_tokens":100}"#;
const GENERATION_MAX_TOKENS: u64 = 100;
const BYTES_PER_ESTIMATED_TOKEN: u64 = 4;
/// Estimated at about 4000 tokens: one fits [`TOKENS_PER_MINUTE`], two do not.
const LARGE_REQUEST: &str = r#"{"model":"claude-haiku-4-5","max_tokens":4000}"#;

fn anthropic_reply() -> Reply {
    Reply::json(format!(
        r#"{{"id":"msg_01","model":"claude-sonnet-4-5","content":[],"usage":{{"input_tokens":{INPUT_TOKENS},"output_tokens":{OUTPUT_TOKENS}}}}}"#
    ))
}

async fn broker_for(upstream: &RecordingUpstream) -> RunningBroker {
    RunningBroker::start(
        vec![loopback_policy(AGENT, &[upstream_host(upstream.addr)])],
        |b| b,
    )
    .await
}

#[tokio::test]
async fn an_allowed_request_is_relayed_and_its_token_usage_charged_to_the_agent() {
    let (logs, _logging) = common::logs::capture();
    let upstream = RecordingUpstream::start(anthropic_reply()).await;
    let broker = broker_for(&upstream).await;
    let request_body = r#"{"model":"claude-sonnet-4-5","messages":[]}"#;

    let response = reqwest::Client::new()
        .post(broker.egress_url(&upstream_host(upstream.addr), "v1/messages"))
        .body(request_body)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), anthropic_reply().body);
    let received = upstream.received();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].method, "POST");
    assert_eq!(received[0].target, "/v1/messages");
    assert_eq!(received[0].body_text(), request_body);
    let usage = broker.usage(AGENT);
    assert_eq!(usage.prompt_tokens, INPUT_TOKENS);
    assert_eq!(usage.completion_tokens, OUTPUT_TOKENS);
    assert_eq!(usage.requests, 1);
    assert!(usage.cost_usd > 0.0);
    let completed = logs.lines_with("Egress request completed");
    assert_eq!(completed.len(), 1, "{}", logs.text());
    for field in [
        format!("agent={AGENT}"),
        format!("prompt_tokens={INPUT_TOKENS}"),
        format!("completion_tokens={OUTPUT_TOKENS}"),
    ] {
        assert!(completed[0].contains(&field), "{field}: {completed:?}");
    }
}

#[tokio::test]
async fn an_unreachable_upstream_is_answered_with_bad_gateway_and_nothing_is_charged() {
    let dead = RefusingPort::new();
    let dead_addr = dead.addr;
    let broker = RunningBroker::start(
        vec![loopback_policy(AGENT, &[upstream_host(dead_addr)])],
        |b| b,
    )
    .await;

    let response = reqwest::Client::new()
        .post(broker.egress_url(&upstream_host(dead_addr), "v1/messages"))
        .body("{}")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 502);
    assert_eq!(broker.usage(AGENT).requests, 0);
}

#[tokio::test]
async fn a_response_over_the_recorder_cap_is_relayed_whole_and_recorded_truncated() {
    let upstream =
        RecordingUpstream::start(Reply::new("text/plain", "x".repeat(HUGE_BODY_BYTES))).await;
    let broker = broker_for(&upstream).await;

    let response = reqwest::Client::new()
        .post(broker.egress_url(&upstream_host(upstream.addr), "big"))
        .body("{}")
        .send()
        .await
        .unwrap();

    assert_eq!(response.text().await.unwrap().len(), HUGE_BODY_BYTES);
    let events = broker.events();
    let egress = events
        .iter()
        .find(|e| e.kind == EventKind::Egress)
        .expect("an egress event");
    let stored = egress.detail["response_body"].as_str().unwrap();
    assert_eq!(
        stored,
        "x".repeat(RECORDED_BODY_CAP),
        "not the body's first bytes"
    );
    assert_eq!(egress.detail["response_truncated"], true);
}

#[rstest]
#[case::without_a_slash("")]
#[case::with_a_slash("/")]
#[tokio::test]
async fn a_request_for_a_host_root_is_policy_checked_and_relayed(#[case] root: &str) {
    let upstream = RecordingUpstream::start(Reply::new("text/plain", "root")).await;
    let broker = broker_for(&upstream).await;
    let client = reqwest::Client::new();

    let unlisted = client
        .post(broker.url(&format!("/egress/evil.example.com{root}")))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(unlisted.status(), 403);

    let listed = client
        .post(broker.url(&format!("/egress/{}{root}", upstream_host(upstream.addr))))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(listed.status(), 200);
    assert_eq!(listed.text().await.unwrap(), "root");
    let received = upstream.received();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].target, "/");
    assert_eq!(
        broker.usage(AGENT).requests,
        1,
        "the root request was not metered"
    );
}

#[tokio::test]
async fn the_query_string_reaches_the_upstream_and_encoded_delimiters_stay_in_the_path() {
    let upstream = RecordingUpstream::start(Reply::new("text/plain", "ok")).await;
    let broker = broker_for(&upstream).await;

    let response = reqwest::Client::new()
        .get(broker.egress_url(
            &upstream_host(upstream.addr),
            "v1/models%3Fx?api-version=2024-10-21",
        ))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 200);
    let targets: Vec<String> = upstream.received().into_iter().map(|r| r.target).collect();
    assert_eq!(targets, ["/v1/models%3Fx?api-version=2024-10-21"]);
}

/// An upstream answering one request with a server-sent event stream whose
/// chunks are what the test sends on the returned channel; the stream ends
/// when the sender is dropped.
async fn sse_upstream_fed_by_the_test() -> (SocketAddr, mpsc::UnboundedSender<Bytes>) {
    let (feed, chunks) = mpsc::unbounded_channel::<Bytes>();
    let chunks = Arc::new(Mutex::new(Some(chunks)));
    let router = axum::Router::new().fallback(move || {
        let chunks = chunks
            .lock()
            .unwrap()
            .take()
            .expect("the upstream answers one request");
        async move {
            let stream = futures_util::stream::unfold(chunks, |mut chunks| async move {
                let chunk = chunks.recv().await?;
                Some((Ok::<_, Infallible>(chunk), chunks))
            });
            (
                [("content-type", "text/event-stream")],
                Body::from_stream(stream),
            )
        }
    });
    (serve_upstream(router).await, feed)
}

#[tokio::test]
async fn a_streamed_response_reaches_the_agent_chunk_by_chunk_as_the_upstream_sends_it() {
    let (upstream, feed) = sse_upstream_fed_by_the_test().await;
    let broker = RunningBroker::start(
        vec![loopback_policy(AGENT, &[upstream_host(upstream)])],
        |b| b,
    )
    .await;
    feed.send(Bytes::from_static(SSE_CHUNKS[0].as_bytes()))
        .unwrap();

    let response = reqwest::Client::new()
        .post(broker.egress_url(&upstream_host(upstream), "v1/messages"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let mut body = response.bytes_stream();
    let first = tokio::time::timeout(FIRST_CHUNK_DEADLINE, body.next())
        .await
        .expect("the first chunk did not arrive while the upstream held the rest back: the broker buffers the stream")
        .expect("the stream ended before its first chunk")
        .unwrap();
    assert_eq!(first, SSE_CHUNKS[0].as_bytes());

    for chunk in &SSE_CHUNKS[1..] {
        feed.send(Bytes::from_static(chunk.as_bytes())).unwrap();
    }
    drop(feed);
    let mut received = first.to_vec();
    while let Some(chunk) = body.next().await {
        received.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(String::from_utf8(received).unwrap(), SSE_CHUNKS.concat());
}

#[tokio::test]
async fn a_host_the_upstream_url_cannot_name_is_refused_and_its_rate_tokens_are_given_back() {
    let upstream = RecordingUpstream::start(Reply::json("{}")).await;
    let policy = AgentPolicy {
        budget: Some(Budget {
            tokens_per_minute: Some(TOKENS_PER_MINUTE),
            ..Budget::default()
        }),
        ..loopback_policy(
            AGENT,
            &[UNPARSABLE_HOST.into(), upstream_host(upstream.addr)],
        )
    };
    let broker = RunningBroker::start(vec![policy], |b| b).await;
    let client = reqwest::Client::new();
    let large_to = |host: &str| {
        client
            .post(broker.egress_url(host, "v1/messages"))
            .body(LARGE_REQUEST)
            .send()
    };

    let refused = large_to(UNPARSABLE_HOST).await.unwrap();
    assert_eq!(refused.status(), 403);
    let text = refused.text().await.unwrap();
    assert!(text.contains("invalid egress host"), "{text}");

    let admitted = large_to(&upstream_host(upstream.addr)).await.unwrap();
    assert_eq!(
        admitted.status(),
        200,
        "the refused request kept its rate tokens"
    );
    let over = large_to(&upstream_host(upstream.addr)).await.unwrap();
    assert_eq!(over.status(), 429, "tokens_per_minute was not enforced");
    assert_eq!(upstream.hits(), 1);
    assert_eq!(broker.usage(AGENT).requests, 1);
}

#[rstest]
#[case::a_public_address_outside_the_allowlist("1.1.1.1", "not_in_allowlist")]
#[case::a_private_address_in_the_allowlist("10.1.2.3", "private_address")]
#[tokio::test]
async fn under_tls_an_address_literal_is_refused_if_private_or_not_allowlisted(
    #[case] host: &str,
    #[case] reason: &str,
) {
    const ALLOWLISTED_PRIVATE: &str = "10.1.2.3";
    let files = BrokerFiles::new();
    let broker = EgressBroker::new(UsageStore::with_path(files.usage_path.clone()).unwrap());
    broker
        .attach_event_log(std::sync::Arc::new(
            EventLog::create_at("test-run", files.events_path.clone()).unwrap(),
        ))
        .await;
    broker
        .try_register(loopback_policy(AGENT, &[ALLOWLISTED_PRIVATE.into()]))
        .await
        .unwrap();
    let broker = RunningBroker {
        addr: serve_broker(broker).await,
        files,
    };

    let response = reqwest::Client::new()
        .post(broker.egress_url(host, "v1"))
        .body("{}")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 403);
    let events = broker.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].kind, EventKind::EgressDenied);
    assert_eq!(events[0].detail["reason"], reason);
    assert_eq!(events[0].outcome(), Some(Outcome::DeniedNotInAllowlist));
}

#[rstest]
#[case::lease_expired(Refusal::Unavailable, 503, "budget store unavailable", true)]
#[case::store_failed(Refusal::Fails, 500, "usage store unavailable", false)]
#[tokio::test]
async fn a_request_the_budget_store_cannot_reserve_is_refused_before_the_upstream(
    #[case] refusal: Refusal,
    #[case] status: u16,
    #[case] message: &str,
    #[case] recorded: bool,
) {
    let (logs, _logging) = common::logs::capture();
    let upstream = RecordingUpstream::start(anthropic_reply()).await;
    let budgets = RefusingBudgets::new(refusal);
    let store = budgets.clone();
    let policy = AgentPolicy {
        budget: Some(Budget {
            max_tokens: Some(TOKENS_PER_MINUTE),
            ..Budget::default()
        }),
        ..loopback_policy(AGENT, &[upstream_host(upstream.addr)])
    };
    let broker = RunningBroker::start(vec![policy], |b| b.with_budget_store(store)).await;
    let egress = broker.egress_url(&upstream_host(upstream.addr), "v1/messages");

    let response = reqwest::Client::new()
        .post(egress)
        .body(GENERATION)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), status);
    assert!(response.text().await.unwrap().contains(message));
    assert_eq!(budgets.asked(), 1);
    assert_eq!(upstream.hits(), 0, "the upstream was reached");
    assert_eq!(broker.usage(AGENT).requests, 0);
    let metrics = metrics_of(&broker).await;
    assert!(
        metrics.contains("qontain_egress_denied_total 1\n"),
        "{metrics}"
    );
    let events = broker.events();
    if recorded {
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].detail["reason"], "budget_store_unavailable");
        assert_eq!(events[0].outcome(), Some(Outcome::DeniedBudget));
    } else {
        assert!(events.is_empty(), "{events:?}");
        let logged = logs.lines_with(STORE_ERROR);
        assert_eq!(logged.len(), 1, "{}", logs.text());
        assert!(logged[0].contains(AGENT), "{logged:?}");
    }
}

async fn metrics_of(broker: &RunningBroker) -> String {
    reqwest::get(broker.url("/metrics"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap()
}

#[rstest]
#[case::a_success_without_usage(StatusCode::OK, End::Complete, true)]
#[case::an_error_that_broke_off(StatusCode::INTERNAL_SERVER_ERROR, End::BrokenOff, true)]
#[case::an_error_that_completed(StatusCode::INTERNAL_SERVER_ERROR, End::Complete, false)]
#[tokio::test]
async fn a_generation_without_readable_usage_is_charged_its_estimate_unless_it_failed_whole(
    #[case] status: StatusCode,
    #[case] end: End,
    #[case] charged: bool,
) {
    const PARTIAL: &str = r#"{"partial":"#;
    let (logs, _logging) = common::logs::capture();
    let upstream = streaming_upstream(Streamed {
        status,
        ..Streamed::ok("application/json", vec![PARTIAL.into()], end)
    })
    .await;
    let broker = RunningBroker::start(
        vec![loopback_policy(AGENT, &[upstream_host(upstream)])],
        |b| b,
    )
    .await;

    let response = reqwest::Client::new()
        .post(broker.egress_url(&upstream_host(upstream), "v1/messages"))
        .body(GENERATION)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), status);
    let body = response.text().await;
    match end {
        End::Complete => assert_eq!(body.unwrap(), PARTIAL),
        End::BrokenOff => assert!(body.is_err(), "a broken-off body ended as complete"),
    }
    // A broken-off body fails at the agent before the broker charges it.
    wait_until("the response is charged", || {
        broker.usage(AGENT).requests == 1
    })
    .await;
    let usage = broker.usage(AGENT);
    let estimated_input = GENERATION.len() as u64 / BYTES_PER_ESTIMATED_TOKEN;
    let (prompt, completion) = if charged {
        (estimated_input, GENERATION_MAX_TOKENS)
    } else {
        (0, 0)
    };
    assert_eq!(
        (usage.prompt_tokens, usage.completion_tokens),
        (prompt, completion)
    );
    assert_eq!(usage.cost_usd > 0.0, charged);
    let events = broker.events();
    let egress = events.iter().find(|e| e.kind == EventKind::Egress).unwrap();
    assert_eq!(egress.detail["status"], status.as_u16());
    assert_eq!(
        egress.detail["metering"],
        if charged { "failed" } else { "not_llm" }
    );
    let metrics = metrics_of(&broker).await;
    assert!(
        metrics.contains(&format!(
            "qontain_metering_failures_total {}\n",
            u8::from(charged)
        )),
        "{metrics}"
    );
    let warned = logs.lines_with("metering_failed");
    assert_eq!(warned.len(), usize::from(charged), "{}", logs.text());
    if charged {
        assert!(
            warned[0].contains(&format!("charged_tokens={}", prompt + completion)),
            "{warned:?}"
        );
    }
    let stream_errors = logs.lines_with("Upstream stream error");
    assert_eq!(stream_errors.len(), usize::from(end == End::BrokenOff));
}

#[tokio::test]
async fn an_agent_that_hangs_up_mid_stream_is_still_charged_for_the_whole_response() {
    const INPUT: u64 = 700;
    const OUTPUT: u64 = 250;
    /// Enough after the hang-up for the broker to find the agent gone.
    const FILLER_CHUNKS: usize = 64;
    const FILLER_BYTES: usize = 64 * 1024;
    let (upstream, feed) = sse_upstream_fed_by_the_test().await;
    let broker = RunningBroker::start(
        vec![loopback_policy(AGENT, &[upstream_host(upstream)])],
        |b| b,
    )
    .await;
    let start = format!(
        r#"data: {{"type":"message_start","message":{{"model":"claude-haiku-4-5","usage":{{"input_tokens":{INPUT},"output_tokens":1}}}}}}"#
    ) + "\n\n";
    let filler = format!(
        r#"data: {{"type":"content_block_delta","delta":{{"text":"{}"}}}}"#,
        "x".repeat(FILLER_BYTES)
    ) + "\n\n";
    let end = format!(r#"data: {{"type":"message_delta","usage":{{"output_tokens":{OUTPUT}}}}}"#)
        + "\n\n";
    feed.send(Bytes::from(start.clone())).unwrap();

    let response = reqwest::Client::new()
        .post(broker.egress_url(&upstream_host(upstream), "v1/messages"))
        .body("{}")
        .send()
        .await
        .unwrap();
    let mut body = response.bytes_stream();
    let first = tokio::time::timeout(FIRST_CHUNK_DEADLINE, body.next())
        .await
        .expect("the first chunk arrives")
        .expect("the stream has a first chunk")
        .unwrap();
    assert_eq!(first, start.as_bytes());
    drop(body);
    for _ in 0..FILLER_CHUNKS {
        feed.send(Bytes::from(filler.clone())).unwrap();
    }
    feed.send(Bytes::from(end.clone())).unwrap();
    drop(feed);

    let sent = (start.len() + FILLER_CHUNKS * filler.len() + end.len()) as u64;
    wait_until("the whole response is metered", || {
        broker.usage(AGENT).requests == 1
    })
    .await;
    let usage = broker.usage(AGENT);
    assert_eq!(
        usage.bytes_in, sent,
        "the broker stopped reading at the hang-up"
    );
    assert_eq!(
        (usage.prompt_tokens, usage.completion_tokens),
        (INPUT, OUTPUT)
    );
}

#[tokio::test]
async fn a_store_that_reports_the_cost_ceiling_trips_the_breaker_and_is_told_so() {
    let upstream = RecordingUpstream::start(anthropic_reply()).await;
    let budgets = RefusingBudgets::new(Refusal::CeilingReached);
    let store = budgets.clone();
    let mut breaker = None;
    let broker = RunningBroker::start(
        vec![loopback_policy(AGENT, &[upstream_host(upstream.addr)])],
        |b| {
            let b = b.with_budget_store(store);
            breaker = Some(b.breaker());
            b
        },
    )
    .await;
    let breaker = breaker.unwrap();
    let client = reqwest::Client::new();
    let egress = broker.egress_url(&upstream_host(upstream.addr), "v1/messages");

    let over = client.post(&egress).body(GENERATION).send().await.unwrap();
    let after = client.post(&egress).body(GENERATION).send().await.unwrap();

    assert_eq!(over.status(), 503);
    assert!(
        over.text()
            .await
            .unwrap()
            .contains("circuit breaker tripped")
    );
    assert_eq!(after.status(), 503, "egress was not halted");
    assert!(breaker.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(budgets.breaker_sets(), [true]);
    assert_eq!(budgets.asked(), 1, "admission ran after the trip");
    assert_eq!(upstream.hits(), 0);
    let events = broker.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].detail["reason"], "cost_ceiling");
    assert_eq!(events[0].outcome(), Some(Outcome::DeniedBudget));
}

#[tokio::test]
async fn a_request_that_never_reached_the_upstream_gives_its_reservation_back() {
    let upstream = RecordingUpstream::start(anthropic_reply()).await;
    let refusing = RefusingPort::new();
    let dead = refusing.addr;
    let estimate = GENERATION.len() as u64 / BYTES_PER_ESTIMATED_TOKEN + GENERATION_MAX_TOKENS;
    // Room for one estimate, not two.
    let policy = AgentPolicy {
        budget: Some(Budget {
            max_tokens: Some(estimate * 3 / 2),
            ..Budget::default()
        }),
        ..loopback_policy(AGENT, &[upstream_host(dead), upstream_host(upstream.addr)])
    };
    let broker = RunningBroker::start(vec![policy], |b| b).await;
    let client = reqwest::Client::new();
    let send = |host: String| {
        client
            .post(broker.egress_url(&host, "v1/messages"))
            .body(GENERATION)
            .send()
    };

    let failed = send(upstream_host(dead)).await.unwrap();
    let next = send(upstream_host(upstream.addr)).await.unwrap();

    assert_eq!(failed.status(), 502);
    assert_eq!(
        next.status(),
        200,
        "the failed request kept its reservation"
    );
    assert_eq!(upstream.hits(), 1);
}

#[tokio::test]
async fn under_a_cost_ceiling_an_agent_without_a_budget_is_capped_at_the_default_concurrency() {
    /// `budget.max_concurrent_requests`' default.
    const DEFAULT_CONCURRENCY: usize = 16;
    const CEILING_USD: f64 = 1_000_000.0;
    let in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let (held, open) = (in_flight.clone(), release.clone());
    let upstream = serve_upstream(axum::Router::new().fallback(move || {
        let (held, open) = (held.clone(), open.clone());
        async move {
            held.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _released = open.acquire().await.unwrap();
            "ok"
        }
    }))
    .await;
    let broker = RunningBroker::start(
        vec![loopback_policy(AGENT, &[upstream_host(upstream)])],
        |b| b.with_cost_ceiling([AGENT], CEILING_USD),
    )
    .await;
    let egress = broker.egress_url(&upstream_host(upstream), "v1");
    let client = reqwest::Client::new();
    let holding: Vec<_> = (0..DEFAULT_CONCURRENCY)
        .map(|_| tokio::spawn(client.post(&egress).body("{}").send()))
        .collect();
    wait_until("every slot is held at the upstream", || {
        in_flight.load(std::sync::atomic::Ordering::SeqCst) == DEFAULT_CONCURRENCY
    })
    .await;

    let refused = client.post(&egress).body("{}").send().await.unwrap();

    assert_eq!(refused.status(), 429);
    assert!(
        refused
            .text()
            .await
            .unwrap()
            .contains("too many concurrent requests")
    );
    release.add_permits(DEFAULT_CONCURRENCY);
    for request in holding {
        assert_eq!(request.await.unwrap().unwrap().status(), 200);
    }
}

#[tokio::test]
async fn a_request_naming_no_model_takes_nothing_from_tokens_per_minute() {
    /// Each request is estimated at more than half the bucket.
    const BUCKET: u64 = 5000;
    let in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let (held, open) = (in_flight.clone(), release.clone());
    let upstream = serve_upstream(axum::Router::new().fallback(move || {
        let (held, open) = (held.clone(), open.clone());
        async move {
            held.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _released = open.acquire().await.unwrap();
            "ok"
        }
    }))
    .await;
    let policy = AgentPolicy {
        budget: Some(Budget {
            tokens_per_minute: Some(BUCKET),
            ..Budget::default()
        }),
        ..loopback_policy(AGENT, &[upstream_host(upstream)])
    };
    let broker = RunningBroker::start(vec![policy], |b| b).await;
    let egress = broker.egress_url(&upstream_host(upstream), "v1");
    let client = reqwest::Client::new();
    let first = tokio::spawn(client.post(&egress).body("{}").send());
    wait_until("the first request is at the upstream", || {
        in_flight.load(std::sync::atomic::Ordering::SeqCst) == 1
    })
    .await;

    let second = tokio::spawn(client.post(&egress).body("{}").send());
    wait_until("the second request is at the upstream or answered", || {
        in_flight.load(std::sync::atomic::Ordering::SeqCst) == 2 || second.is_finished()
    })
    .await;

    release.add_permits(2);
    assert_eq!(
        second.await.unwrap().unwrap().status(),
        200,
        "the bucket was charged"
    );
    assert_eq!(first.await.unwrap().unwrap().status(), 200);
}
