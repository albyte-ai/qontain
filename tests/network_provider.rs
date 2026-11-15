//! Provider response shapes and model ids. Recorded provider responses
//! (tests/fixtures/providers, written by hand from each API's documented
//! response shapes) relayed through the broker must be metered to exactly
//! these token counts and this cost, and reach the agent byte for byte. A
//! change in what a fixture is charged is a metering regression unless the
//! price table changed on purpose.

mod common {
    pub mod network;
}

use common::network::{AGENT, RunningBroker, loopback_policy, serve_upstream, wait_until};
use qontain::network::broker::AgentPolicy;
use qontain::network::provider::{normalize_model, price_for};
use qontain::state::events::EventKind;
use rstest::rstest;
use std::net::SocketAddr;

const FIXTURE_DIR: &str = "tests/fixtures/providers";
/// The request header naming the fixture the upstream answers with.
const FIXTURE_HEADER: &str = "x-fixture";
/// The upstream sends a fixture in pieces this size, so usage arrives split
/// across reads as it does from a real upstream.
const UPSTREAM_CHUNK: usize = 97;

struct Fixture {
    file: &'static str,
    host: &'static str,
    path: &'static str,
    prompt_tokens: u64,
    completion_tokens: u64,
    cost_usd: f64,
}

const FIXTURES: &[Fixture] = &[
    // claude-sonnet-4-5 at $3/$15: 2048 input, 1024 cache writes at 1.25x,
    // 512 cache reads at 0.1x, 503 output.
    Fixture {
        file: "anthropic/messages.json",
        host: "api.anthropic.com",
        path: "v1/messages",
        prompt_tokens: 3584,
        completion_tokens: 503,
        cost_usd: (2048.0 * 3.0 + 1024.0 * 3.75 + 512.0 * 0.3 + 503.0 * 15.0) / 1e6,
    },
    // claude-haiku-4-5 at $1/$5: input and cache reads in message_start,
    // final output in message_delta; a "usage" inside text is not usage.
    Fixture {
        file: "anthropic/messages_stream.sse",
        host: "api.anthropic.com",
        path: "v1/messages",
        prompt_tokens: 3568,
        completion_tokens: 389,
        cost_usd: (1520.0 * 1.0 + 2048.0 * 0.1 + 389.0 * 5.0) / 1e6,
    },
    // gpt-4o-mini at $0.15/$0.60; cached prompt tokens are charged as input.
    Fixture {
        file: "openai/chat_completions.json",
        host: "api.openai.com",
        path: "v1/chat/completions",
        prompt_tokens: 1350,
        completion_tokens: 210,
        cost_usd: (1350.0 * 0.15 + 210.0 * 0.60) / 1e6,
    },
    // gpt-4.1 at $2/$8, usage in the stream_options.include_usage chunk.
    Fixture {
        file: "openai/chat_completions_stream.sse",
        host: "api.openai.com",
        path: "v1/chat/completions",
        prompt_tokens: 42,
        completion_tokens: 87,
        cost_usd: (42.0 * 2.0 + 87.0 * 8.0) / 1e6,
    },
    // gpt-5 at $1.25/$10; reasoning tokens are part of output_tokens.
    Fixture {
        file: "openai/responses.json",
        host: "api.openai.com",
        path: "v1/responses",
        prompt_tokens: 812,
        completion_tokens: 1450,
        cost_usd: (812.0 * 1.25 + 1450.0 * 10.0) / 1e6,
    },
    // o4-mini at $1.10/$4.40, usage in response.completed.
    Fixture {
        file: "openai/responses_stream.sse",
        host: "api.openai.com",
        path: "v1/responses",
        prompt_tokens: 64,
        completion_tokens: 300,
        cost_usd: (64.0 * 1.10 + 300.0 * 4.40) / 1e6,
    },
    // gemini-2.5-flash at $0.30/$2.50; thoughts are output.
    Fixture {
        file: "gemini/generate_content.json",
        host: "generativelanguage.googleapis.com",
        path: "v1beta/models/gemini-2.5-flash:generateContent",
        prompt_tokens: 1024,
        completion_tokens: 768,
        cost_usd: (1024.0 * 0.30 + 768.0 * 2.50) / 1e6,
    },
    // gemini-2.5-pro at $1.25/$10, a JSON-array stream with cumulative usage.
    Fixture {
        file: "gemini/stream_generate_content.json",
        host: "generativelanguage.googleapis.com",
        path: "v1beta/models/gemini-2.5-pro:streamGenerateContent",
        prompt_tokens: 20,
        completion_tokens: 31,
        cost_usd: (20.0 * 1.25 + 31.0 * 10.0) / 1e6,
    },
    // gemini-2.0-flash at $0.10/$0.40, alt=sse, half the prompt cached.
    Fixture {
        file: "gemini/stream_generate_content.sse",
        host: "generativelanguage.googleapis.com",
        path: "v1beta/models/gemini-2.0-flash:streamGenerateContent?alt=sse",
        prompt_tokens: 4096,
        completion_tokens: 100,
        cost_usd: (2048.0 * 0.10 + 2048.0 * 0.01 + 100.0 * 0.40) / 1e6,
    },
    // The model comes from the URL: a cross-region Claude Sonnet 4.5
    // profile, at $3/$15 with cache writes and reads.
    Fixture {
        file: "bedrock/converse.json",
        host: "bedrock-runtime.us-east-1.amazonaws.com",
        path: "model/us.anthropic.claude-sonnet-4-5-20250929-v1:0/converse",
        prompt_tokens: 1100,
        completion_tokens: 120,
        cost_usd: (300.0 * 3.0 + 200.0 * 3.75 + 600.0 * 0.3 + 120.0 * 15.0) / 1e6,
    },
    // A deployment name in the URL, priced at the model the response names
    // (gpt-4o at $2.50/$10).
    Fixture {
        file: "azure/chat_completions.json",
        host: "fixture-resource.openai.azure.com",
        path: "openai/deployments/prod-chat/chat/completions?api-version=2024-10-21",
        prompt_tokens: 500,
        completion_tokens: 100,
        cost_usd: (500.0 * 2.50 + 100.0 * 10.0) / 1e6,
    },
    // gpt-4o-mini, after Azure's prompt_filter_results chunk.
    Fixture {
        file: "azure/chat_completions_stream.sse",
        host: "fixture-resource.openai.azure.com",
        path: "openai/deployments/prod-chat/chat/completions?api-version=2024-10-21",
        prompt_tokens: 77,
        completion_tokens: 33,
        cost_usd: (77.0 * 0.15 + 33.0 * 0.60) / 1e6,
    },
];

fn fixture_bytes(file: &str) -> Vec<u8> {
    let path = format!("{FIXTURE_DIR}/{file}");
    std::fs::read(&path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"))
}

/// Serves the fixture named in [`FIXTURE_HEADER`].
async fn fixture_upstream() -> SocketAddr {
    let router = axum::Router::new().fallback(|headers: axum::http::HeaderMap| async move {
        let file = headers[FIXTURE_HEADER]
            .to_str()
            .expect("a fixture name")
            .to_string();
        let content_type = if file.ends_with(".sse") {
            "text/event-stream"
        } else {
            "application/json"
        };
        let chunks: Vec<Result<Vec<u8>, std::io::Error>> = fixture_bytes(&file)
            .chunks(UPSTREAM_CHUNK)
            .map(|c| Ok(c.to_vec()))
            .collect();
        (
            [("content-type", content_type)],
            axum::body::Body::from_stream(futures_util::stream::iter(chunks)),
        )
    });
    serve_upstream(router).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recorded_provider_responses_are_metered_exactly_and_relayed_intact() {
    let upstream = fixture_upstream().await;
    let mut hosts: Vec<&str> = FIXTURES.iter().map(|f| f.host).collect();
    hosts.dedup();
    let allowed: Vec<String> = hosts
        .iter()
        .map(|h| format!("{h}:{}", upstream.port()))
        .collect();
    let policy = AgentPolicy {
        budget: Some(
            serde_json::from_value(serde_json::json!({
                "max_tokens": 100_000_000u64,
                "max_cost_usd": 1000.0,
            }))
            .expect("a budget"),
        ),
        ..loopback_policy(AGENT, &allowed)
    };
    let broker = RunningBroker::start(vec![policy], |mut b| {
        for host in &hosts {
            b = b.with_test_resolution(host, upstream);
        }
        b
    })
    .await;

    let client = reqwest::Client::new();
    let mut failures = Vec::new();
    for (i, f) in FIXTURES.iter().enumerate() {
        let before = broker.usage(AGENT);
        let response = client
            .post(broker.egress_url(&format!("{}:{}", f.host, upstream.port()), f.path))
            .header(FIXTURE_HEADER, f.file)
            .body(r#"{"max_tokens":64}"#)
            .send()
            .await
            .expect("send through the broker");
        assert_eq!(response.status(), 200, "{}", f.file);
        let body = response.bytes().await.expect("read the response");
        assert!(
            body == fixture_bytes(f.file),
            "{} was not relayed intact",
            f.file
        );

        wait_until(&format!("{} is metered", f.file), || {
            broker.usage(AGENT).requests > before.requests
        })
        .await;
        let after = broker.usage(AGENT);
        let charged = (
            after.prompt_tokens - before.prompt_tokens,
            after.completion_tokens - before.completion_tokens,
            after.cost_usd - before.cost_usd,
        );
        let event = broker
            .events()
            .into_iter()
            .filter(|e| e.kind == EventKind::Egress)
            .nth(i)
            .expect("an egress event per fixture");
        let metering = event.detail["metering"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        if charged.0 != f.prompt_tokens
            || charged.1 != f.completion_tokens
            || (charged.2 - f.cost_usd).abs() > 1e-12
            || metering != "metered"
        {
            failures.push(format!(
                "{}: charged {} + {} tokens, ${:.10} ({metering}); expected {} + {}, ${:.10}",
                f.file,
                charged.0,
                charged.1,
                charged.2,
                f.prompt_tokens,
                f.completion_tokens,
                f.cost_usd
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn every_fixture_on_disk_is_checked() {
    let mut on_disk = Vec::new();
    for provider in std::fs::read_dir(FIXTURE_DIR).expect("list the fixture directory") {
        let provider = provider.expect("a provider directory");
        for file in std::fs::read_dir(provider.path()).expect("list a provider's fixtures") {
            on_disk.push(format!(
                "{}/{}",
                provider.file_name().to_string_lossy(),
                file.expect("a fixture").file_name().to_string_lossy()
            ));
        }
    }
    on_disk.sort();
    let mut listed: Vec<String> = FIXTURES.iter().map(|f| f.file.to_string()).collect();
    listed.sort();
    assert_eq!(on_disk, listed);
}

#[rstest]
#[case::anthropic_snapshot_date("claude-3-5-sonnet-20241022", "claude-3-5-sonnet")]
#[case::latest_alias("claude-3-5-sonnet-latest", "claude-3-5-sonnet")]
#[case::sonnet_4_5_snapshot("claude-sonnet-4-5-20250929", "claude-sonnet-4-5")]
#[case::opus_4_1_snapshot("claude-opus-4-1-20250805", "claude-opus-4-1")]
#[case::haiku_3_5_snapshot("claude-3-5-haiku-20241022", "claude-3-5-haiku")]
#[case::bedrock_model_id("anthropic.claude-3-5-sonnet-20240620-v1:0", "claude-3-5-sonnet")]
#[case::bedrock_cross_region_profile(
    "us.anthropic.claude-sonnet-4-5-20250929-v1:0",
    "claude-sonnet-4-5"
)]
#[case::vertex_version("claude-opus-4-5@20251101", "claude-opus-4-5")]
#[case::upper_case("Claude-Haiku-4-5", "claude-haiku-4-5")]
#[case::openai_snapshot_date("gpt-4o-2024-08-06", "gpt-4o")]
#[case::openai_mini_snapshot_date("gpt-4o-mini-2024-07-18", "gpt-4o-mini")]
#[case::platform_prefix("openai/gpt-4.1", "gpt-4.1")]
#[case::o3_mini_snapshot_date("o3-mini-2025-01-31", "o3-mini")]
fn a_snapshot_or_platform_model_id_is_priced_as_its_model(#[case] id: &str, #[case] model: &str) {
    assert_eq!(normalize_model(id), model);
    assert_eq!(price_for(Some(id), 0), price_for(Some(model), 0));
}
