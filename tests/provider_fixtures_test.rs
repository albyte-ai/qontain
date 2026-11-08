//! Recorded provider responses (tests/fixtures/providers, written by hand
//! from each API's documented response shapes) relayed through the broker:
//! each must be metered to exactly these token counts and this cost, and
//! reach the agent byte for byte. A change in what a fixture is charged is
//! a metering regression unless the price table changed on purpose.

use qontain::network::broker::{AgentPolicy, EgressBroker};
use qontain::state::events::{EventKind, EventLog};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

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
    std::fs::read(format!("tests/fixtures/providers/{file}")).unwrap()
}

/// Serves the fixture named in `x-fixture`, in small chunks so usage
/// arrives split across reads as it does from a real upstream.
async fn fixture_upstream() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = axum::Router::new().fallback(|headers: axum::http::HeaderMap| async move {
        let file = headers["x-fixture"].to_str().unwrap().to_string();
        let content_type = if file.ends_with(".sse") {
            "text/event-stream"
        } else {
            "application/json"
        };
        let chunks: Vec<Result<Vec<u8>, std::io::Error>> = fixture_bytes(&file)
            .chunks(97)
            .map(|c| Ok(c.to_vec()))
            .collect();
        axum::response::Response::builder()
            .header("content-type", content_type)
            .body(axum::body::Body::from_stream(futures_util::stream::iter(
                chunks,
            )))
            .unwrap()
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recorded_provider_responses_are_metered_exactly() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = fixture_upstream().await;
    let mut broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("usage.json")).unwrap(),
    );
    let mut hosts: Vec<&str> = FIXTURES.iter().map(|f| f.host).collect();
    hosts.dedup();
    for host in &hosts {
        broker = broker.with_test_resolution(host, upstream);
    }
    let log = Arc::new(EventLog::create_at("fixtures", dir.path().join("events.jsonl")).unwrap());
    broker.attach_event_log(log).await;
    broker
        .try_register(AgentPolicy {
            agent_name: "metered".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: hosts
                .iter()
                .map(|h| format!("{h}:{}", upstream.port()))
                .collect(),
            budget: Some(
                serde_json::from_value(serde_json::json!({
                    "max_tokens": 100_000_000u64,
                    "max_cost_usd": 1000.0,
                }))
                .unwrap(),
            ),
            ..Default::default()
        })
        .await
        .unwrap();
    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });

    let client = reqwest::Client::new();
    let mut failures = Vec::new();
    for (i, f) in FIXTURES.iter().enumerate() {
        let before = usage.current("metered");
        let response = client
            .post(format!(
                "http://{addr}/egress/{}:{}/{}",
                f.host,
                upstream.port(),
                f.path
            ))
            .header("x-fixture", f.file)
            .body(r#"{"max_tokens":64}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "{}", f.file);
        let body = response.bytes().await.unwrap();
        assert_eq!(
            body,
            fixture_bytes(f.file),
            "{} was not relayed intact",
            f.file
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while usage.current("metered").requests <= before.requests {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{} never metered",
                f.file
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let after = usage.current("metered");
        let got = (
            after.prompt_tokens - before.prompt_tokens,
            after.completion_tokens - before.completion_tokens,
            after.cost_usd - before.cost_usd,
        );
        let event = EventLog::read_at(&dir.path().join("events.jsonl"))
            .unwrap()
            .into_iter()
            .filter(|e| e.kind == EventKind::Egress)
            .nth(i)
            .unwrap();
        let metering = event.detail["metering"].as_str().unwrap_or("").to_string();
        if got.0 != f.prompt_tokens
            || got.1 != f.completion_tokens
            || (got.2 - f.cost_usd).abs() > 1e-12
            || metering != "metered"
        {
            failures.push(format!(
                "{}: charged {} + {} tokens, ${:.10} ({metering}); expected {} + {}, ${:.10}",
                f.file, got.0, got.1, got.2, f.prompt_tokens, f.completion_tokens, f.cost_usd
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Every fixture file is listed above, so none is silently skipped.
#[test]
fn every_fixture_is_checked() {
    let mut on_disk = Vec::new();
    for provider in std::fs::read_dir("tests/fixtures/providers").unwrap() {
        let provider = provider.unwrap();
        for file in std::fs::read_dir(provider.path()).unwrap() {
            on_disk.push(format!(
                "{}/{}",
                provider.file_name().to_string_lossy(),
                file.unwrap().file_name().to_string_lossy()
            ));
        }
    }
    on_disk.sort();
    let mut listed: Vec<String> = FIXTURES.iter().map(|f| f.file.to_string()).collect();
    listed.sort();
    assert_eq!(on_disk, listed);
}
