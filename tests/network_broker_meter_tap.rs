//! What a relayed response is charged: its usage, read from the head and
//! tail the tap keeps of it however long it is, or the request's estimate
//! when a billable response reports none it can read.

mod common {
    pub mod network;
    pub mod provider_broker;
}

use common::network::AGENT;
use common::provider_broker::{AZURE, Answer, BEDROCK, ProviderBroker, Setup, budget};
use qontain::state::events::{Event, EventKind};
use qontain::state::usage::AgentUsage;
use rstest::rstest;
use std::time::Duration;

/// The broker's own bytes-per-token input estimate.
const BYTES_PER_TOKEN: u64 = 4;
/// The output an estimate assumes when a request sets no limit.
const DEFAULT_MAX_OUTPUT: u64 = 4096;
/// How the upstream splits a large body.
const UPSTREAM_CHUNK: usize = 16 * 1024;
/// More than the flight recorder keeps of a response.
const LARGER_THAN_THE_RECORDER: usize = 600 * 1024;

/// One request relayed through the broker and what it was charged.
struct Relayed {
    status: u16,
    body: String,
    usage: AgentUsage,
    event: Event,
    metrics: String,
}

/// Relay `request` to `path` on `host` (the upstream itself if None),
/// answered with `answer`, for an agent under `spend_budget`.
async fn relay(
    spend_budget: Option<&str>,
    host: Option<&str>,
    path: &str,
    request: &str,
    answer: Answer,
) -> Relayed {
    let b = ProviderBroker::start(
        Setup {
            budget: spend_budget.map(budget),
            ..Setup::default()
        },
        move |_: &str| answer.clone(),
    )
    .await;
    let host = host.map_or_else(|| b.upstream_host(), str::to_string);
    let (status, body) = b.post(&host, path, request).await;
    let event = b
        .broker
        .events()
        .into_iter()
        .rfind(|e| e.kind == EventKind::Egress)
        .expect("an egress event");
    let metrics = reqwest::get(b.broker.url("/metrics"))
        .await
        .expect("read the metrics")
        .text()
        .await
        .expect("a metrics body");
    Relayed {
        status,
        body,
        usage: b.broker.usage(AGENT),
        event,
        metrics,
    }
}

fn sse(events: &[&str]) -> Vec<String> {
    events.iter().map(|e| format!("data: {e}\n\n")).collect()
}

/// A claude-haiku-4-5 stream of `deltas` text events between
/// `message_start` (700 input and 300 cache-read tokens) and
/// `message_delta` (250 output tokens).
fn long_anthropic_stream(deltas: usize) -> String {
    let mut body = String::from(
        "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-haiku-4-5\",\"usage\":{\"input_tokens\":700,\"cache_read_input_tokens\":300,\"output_tokens\":1}}}\n\n",
    );
    for i in 0..deltas {
        body.push_str(&format!(
            "event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"chunk {i} \u{00e9}\u{00e9}\"}}}}\n\n"
        ));
    }
    body.push_str("event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":250}}\n\n");
    body.push_str("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n");
    body
}

fn openai_stream() -> Vec<String> {
    let mut chunks: Vec<String> = (0..3)
        .map(|i| format!("data:{{\"id\":\"c\",\"model\":\"gpt-4o-mini\",\"choices\":[{{\"delta\":{{\"content\":\"{i}\"}}}}],\"usage\":null}}\n\n"))
        .collect();
    chunks.push("data:{\"id\":\"c\",\"model\":\"gpt-4o-mini\",\"choices\":[],\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":30,\"total_tokens\":150}}\n\n".into());
    chunks.push("data: [DONE]\n\n".into());
    chunks
}

fn large_json_response() -> String {
    let text = "x".repeat(LARGER_THAN_THE_RECORDER);
    format!(
        r#"{{"id":"msg","model":"claude-sonnet-4-5","content":[{{"type":"text","text":"{text}"}}],"usage":{{"input_tokens":4000,"output_tokens":9000}}}}"#
    )
}

fn in_upstream_chunks(body: &str) -> Vec<Vec<u8>> {
    body.as_bytes()
        .chunks(UPSTREAM_CHUNK)
        .map(<[u8]>::to_vec)
        .collect()
}

#[rstest]
#[case::anthropic_usage_split_over_spaced_out_events(
    "text/event-stream",
    sse(&[
        r#"{"type":"message_start","message":{"model":"claude-sonnet-4-5","usage":{"input_tokens":700,"output_tokens":1}}}"#,
        r#"{"type":"content_block_delta","delta":{"text":"hi"}}"#,
        r#"{"type":"message_delta","usage":{"output_tokens":250}}"#,
    ]).concat(),
    Duration::from_millis(100),
    "{}",
    (700, 250),
    (700.0 * 3.0 + 250.0 * 15.0) / 1e6,
    false
)]
// About 1 MB: message_start is only in the head, message_delta only in the
// tail, and the cut points fall inside multi-byte characters.
#[case::a_long_stream_from_its_start_and_its_end(
    "text/event-stream",
    long_anthropic_stream(10_000),
    Duration::ZERO,
    r#"{"model":"claude-haiku-4-5","stream":true}"#,
    (1000, 250),
    (700.0 * 1.0 + 300.0 * 0.1 + 250.0 * 5.0) / 1e6,
    true
)]
#[case::openai_usage_chunk(
    "text/event-stream",
    openai_stream().concat(),
    Duration::ZERO,
    r#"{"model":"gpt-4o-mini","stream":true}"#,
    (120, 30),
    (120.0 * 0.15 + 30.0 * 0.60) / 1e6,
    false
)]
#[case::json_larger_than_the_recorder_keeps(
    "application/json",
    large_json_response(),
    Duration::ZERO,
    r#"{"model":"claude-sonnet-4-5"}"#,
    (4000, 9000),
    (4000.0 * 3.0 + 9000.0 * 15.0) / 1e6,
    true
)]
#[tokio::test]
async fn a_response_is_metered_from_the_usage_it_reports_and_relayed_whole(
    #[case] content_type: &'static str,
    #[case] response: String,
    #[case] gap: Duration,
    #[case] request: &str,
    #[case] tokens: (u64, u64),
    #[case] cost_usd: f64,
    #[case] truncated: bool,
) {
    let chunks = if gap.is_zero() {
        in_upstream_chunks(&response)
    } else {
        response
            .split_inclusive("\n\n")
            .map(|e| e.as_bytes().to_vec())
            .collect()
    };
    let r = relay(
        None,
        None,
        "v1/messages",
        request,
        Answer::chunked(content_type, chunks, gap),
    )
    .await;

    assert_eq!(r.status, 200);
    assert!(r.body == response, "the response was not relayed intact");
    assert_eq!((r.usage.prompt_tokens, r.usage.completion_tokens), tokens);
    assert!(
        (r.usage.cost_usd - cost_usd).abs() < 1e-12,
        "{}",
        r.usage.cost_usd
    );
    assert_eq!(r.event.detail["metering"], "metered");
    assert_eq!(r.event.detail["response_truncated"], truncated);
}

#[rstest]
// InvokeModel's streaming reply is a binary event stream with the usage
// inside base64: nothing the broker can read.
#[case::bedrock_binary_event_stream(
    Some(BEDROCK),
    "model/anthropic.claude-haiku-4-5-20251001-v1:0/invoke-with-response-stream",
    r#"{"messages":[],"max_tokens":300}"#,
    Answer::chunked(
        "application/vnd.amazon.eventstream",
        ["\u{0}\u{0}binary-frame{\"bytes\":\"eyJ0eXBlIjoibWVzc2FnZV9zdGFydCJ9\"}"],
        Duration::ZERO,
    ),
    300,
    (1.0, 5.0)
)]
// Azure names the deployment, not the model, so the estimate is priced at
// the highest known rate.
#[case::azure_deployment_without_usage(
    Some(AZURE),
    "openai/deployments/unmetered-dep/chat/completions",
    "{}",
    Answer::json(r#"{"choices":[]}"#),
    DEFAULT_MAX_OUTPUT,
    (15.0, 75.0)
)]
// Not a provider host, but the request names a model.
#[case::a_generation_of_unknown_shape(
    None,
    "v1/messages",
    r#"{"model":"claude-haiku-4-5","max_tokens":200}"#,
    Answer::json(r#"{"result":"opaque"}"#),
    200,
    (1.0, 5.0)
)]
#[tokio::test]
async fn a_billable_response_without_readable_usage_is_charged_its_estimate(
    #[case] host: Option<&str>,
    #[case] path: &str,
    #[case] request: &str,
    #[case] answer: Answer,
    #[case] output_tokens: u64,
    #[case] rates: (f64, f64),
) {
    let r = relay(Some("max_cost_usd: 100"), host, path, request, answer).await;

    assert_eq!(r.status, 200);
    let input_tokens = request.len() as u64 / BYTES_PER_TOKEN;
    assert_eq!(
        (r.usage.prompt_tokens, r.usage.completion_tokens),
        (input_tokens, output_tokens),
        "not charged the estimate"
    );
    let estimate = (input_tokens as f64 * rates.0 + output_tokens as f64 * rates.1) / 1e6;
    assert!(
        (r.usage.cost_usd - estimate).abs() < 1e-12,
        "{}",
        r.usage.cost_usd
    );
    assert_eq!(r.event.detail["metering"], "failed");
    assert!(
        r.metrics
            .lines()
            .any(|l| l == "qontain_metering_failures_total 1"),
        "{}",
        r.metrics
    );
}

#[tokio::test]
async fn a_response_to_a_non_generation_request_is_not_charged() {
    let r = relay(
        None,
        None,
        "v1/messages",
        "",
        Answer::json(r#"{"data":[{"id":"m"}]}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!((r.usage.total_tokens(), r.usage.cost_usd), (0, 0.0));
    assert_eq!(r.usage.requests, 1);
    assert_eq!(r.event.detail["metering"], "not_llm");
    assert!(
        r.metrics
            .lines()
            .any(|l| l == "qontain_metering_failures_total 0"),
        "{}",
        r.metrics
    );
}
