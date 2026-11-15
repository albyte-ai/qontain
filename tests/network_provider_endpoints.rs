//! Endpoint classification on provider hosts, through the broker: under a
//! token or cost budget an endpoint the broker cannot meter is refused
//! unless explicitly allowed, and providers that name the model in the URL
//! are metered at that model.

mod common {
    pub mod network;
    pub mod provider_broker;
}

use common::network::AGENT;
use common::provider_broker::{
    ANTHROPIC, AZURE, Answer, BEDROCK, GEMINI, OPENAI, ProviderBroker, Setup, budget,
};
use proptest::prelude::*;
use qontain::network::provider::endpoints::{Endpoint, classify};
use qontain::network::provider::price_for;
use qontain::spec::Budget;
use qontain::state::events::{EventKind, Outcome};
use rstest::rstest;

const COST_BUDGET: &str = "max_cost_usd: 100";
const TOKEN_BUDGET: &str = "max_tokens: 1000000";
const BATCH_REQUEST: &str = r#"{"requests":[{"custom_id":"1","params":{"model":"claude-opus-4-1","max_tokens":100000,"messages":[]}}]}"#;

/// Usage where the provider reports it; a bare id for everything else.
fn provider_answers(path: &str) -> Answer {
    match path {
        p if p.ends_with(":generateContent") => Answer::json(
            r#"{"candidates":[],"usageMetadata":{"promptTokenCount":1000,"candidatesTokenCount":200},"modelVersion":"gemini-2.5-flash"}"#,
        ),
        p if p.ends_with("/converse") => Answer::json(
            r#"{"output":{"message":{}},"usage":{"inputTokens":100,"outputTokens":50,"totalTokens":150}}"#,
        ),
        p if p.contains("/openai/deployments/") => Answer::json(
            r#"{"model":"gpt-4o-mini","choices":[],"usage":{"prompt_tokens":40,"completion_tokens":10}}"#,
        ),
        _ => Answer::json(r#"{"id":"batch_1"}"#),
    }
}

async fn start(budget: Option<Budget>, unmetered: &[&str]) -> ProviderBroker {
    ProviderBroker::start(
        Setup {
            budget,
            unmetered: unmetered.iter().map(|u| u.to_string()).collect(),
            ..Setup::default()
        },
        provider_answers,
    )
    .await
}

fn assert_unmetered_denial(b: &ProviderBroker, status: u16, body: &str) {
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("unmetered endpoint under a budget"), "{body}");
    assert!(body.contains("permissions.network.unmetered"), "{body}");
    let denied = b.broker.events().pop().expect("a denial event");
    assert_eq!(denied.kind, EventKind::EgressDenied);
    assert_eq!(denied.outcome(), Some(Outcome::DeniedBudget));
    assert_eq!(denied.detail["reason"], "unmetered_endpoint");
}

#[rstest]
#[case::anthropic_message_batches(COST_BUDGET, ANTHROPIC, "v1/messages/batches")]
#[case::openai_batches(TOKEN_BUDGET, OPENAI, "v1/batches")]
#[case::openai_files(TOKEN_BUDGET, OPENAI, "v1/files")]
#[case::openai_unknown_path(TOKEN_BUDGET, OPENAI, "v1/images/generations")]
#[case::gemini_batches(
    TOKEN_BUDGET,
    GEMINI,
    "v1beta/models/gemini-2.5-pro:batchGenerateContent"
)]
#[case::bedrock_async_invoke(TOKEN_BUDGET, BEDROCK, "async-invoke")]
#[case::azure_batches(TOKEN_BUDGET, AZURE, "openai/batches")]
#[tokio::test]
async fn an_unmetered_provider_endpoint_is_refused_under_a_spend_budget_before_the_upstream(
    #[case] spend_budget: &str,
    #[case] host: &str,
    #[case] path: &str,
) {
    let b = start(Some(budget(spend_budget)), &[]).await;
    let (status, body) = b.post(host, path, BATCH_REQUEST).await;
    assert_unmetered_denial(&b, status, &body);
    assert_eq!(b.upstream.hits(), 0, "the request reached the upstream");
    assert_eq!(b.broker.usage(AGENT).total_tokens(), 0);
}

#[rstest]
#[case::no_budget(None)]
#[case::a_budget_without_spend_limits(Some("max_tool_calls: 3"))]
#[tokio::test]
async fn without_a_spend_budget_an_unmetered_endpoint_passes_uncharged(
    #[case] non_spend_budget: Option<&str>,
) {
    let b = start(non_spend_budget.map(budget), &[]).await;
    let (status, body) = b.post(ANTHROPIC, "v1/messages/batches", "{}").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(b.upstream.hits(), 1);
    assert_eq!(b.broker.usage(AGENT).total_tokens(), 0);
}

#[tokio::test]
async fn an_explicit_unmetered_allowance_lets_exactly_that_prefix_through() {
    let b = start(
        Some(budget(COST_BUDGET)),
        &["api.anthropic.com/v1/messages/batches"],
    )
    .await;
    for path in [
        "v1/messages/batches",
        "v1/messages/batches/msgbatch_1/cancel",
    ] {
        let (status, body) = b.post(ANTHROPIC, path, "{}").await;
        assert_eq!(status, 200, "{path}: {body}");
    }
    for (host, path) in [(ANTHROPIC, "v1/messages/batchesX"), (OPENAI, "v1/batches")] {
        let (status, body) = b.post(host, path, "{}").await;
        assert_unmetered_denial(&b, status, &body);
    }
    assert_eq!(
        b.upstream.hits(),
        2,
        "a refused request reached the upstream"
    );
    assert_eq!(b.broker.usage(AGENT).cost_usd, 0.0);
}

/// The egress route percent-decodes the path once, so `%252e` reaches the
/// broker as `%2e` and `%5C` as a backslash.
#[rstest]
#[case::encoded_dot_segments_under_a_cost_budget(
    COST_BUDGET,
    "v1/messages/batches/%252e%252e/%252e%252e/%252e%252e/v1/x"
)]
#[case::encoded_dot_segments_under_a_token_budget(
    TOKEN_BUDGET,
    "v1/messages/batches/%252e%252e/%252e%252e/%252e%252e/v1/x"
)]
#[case::backslashes(COST_BUDGET, "v1/messages/batches/x%5C..%5C..%5Cmessages")]
#[tokio::test]
async fn a_provider_path_the_upstream_url_would_rewrite_is_refused_as_unmetered_under_a_spend_budget(
    #[case] spend_budget: &str,
    #[case] path: &str,
) {
    let b = start(Some(budget(spend_budget)), &[]).await;

    let response = reqwest::Client::new()
        .get(b.url(ANTHROPIC, path))
        .send()
        .await
        .expect("send through the broker");

    let status = response.status().as_u16();
    let body = response.text().await.expect("read the response");
    assert_unmetered_denial(&b, status, &body);
    assert_eq!(b.upstream.hits(), 0, "the request reached the upstream");
}

#[tokio::test]
async fn an_unmetered_allowance_does_not_cover_a_path_that_climbs_out_of_it() {
    let b = start(Some(budget(TOKEN_BUDGET)), &["api.openai.com/v1/batches"]).await;

    let (status, body) = b.post(OPENAI, "v1/batches/%252e%252e/files", "{}").await;

    assert_unmetered_denial(&b, status, &body);
    assert_eq!(b.upstream.hits(), 0, "the request reached the upstream");
}

#[rstest]
#[case::bedrock_names_it_only_in_the_url(
    BEDROCK,
    "model/us.anthropic.claude-haiku-4-5-20251001-v1:0/converse",
    r#"{"messages":[],"inferenceConfig":{"maxTokens":64}}"#,
    "bedrock",
    (100, 50),
    "claude-haiku-4-5"
)]
#[case::gemini(
    GEMINI,
    "v1beta/models/gemini-2.5-flash:generateContent",
    r#"{"contents":[],"generationConfig":{"maxOutputTokens":256}}"#,
    "gemini",
    (1000, 200),
    "gemini-2.5-flash"
)]
#[case::azure_names_a_deployment(
    AZURE,
    "openai/deployments/prod-4o/chat/completions",
    r#"{"messages":[]}"#,
    "azure",
    (40, 10),
    "gpt-4o-mini"
)]
#[tokio::test]
async fn a_generation_on_a_provider_that_names_the_model_in_the_url_is_metered(
    #[case] host: &str,
    #[case] path: &str,
    #[case] body: &str,
    #[case] provider: &str,
    #[case] tokens: (u64, u64),
    #[case] priced_as: &str,
) {
    let b = start(Some(budget(COST_BUDGET)), &[]).await;
    let (status, text) = b.post(host, path, body).await;
    assert_eq!(status, 200, "{text}");

    let usage = b.broker.usage(AGENT);
    assert_eq!((usage.prompt_tokens, usage.completion_tokens), tokens);
    let (input, output) = price_for(Some(priced_as), tokens.0);
    let expected = (tokens.0 as f64 * input + tokens.1 as f64 * output) / 1e6;
    assert!(
        (usage.cost_usd - expected).abs() < 1e-12,
        "{}",
        usage.cost_usd
    );
    let event = b.broker.events().pop().expect("an egress event");
    assert_eq!(event.detail["metering"], "metered");
    assert_eq!(event.detail["provider"], provider);
    assert_eq!(b.upstream.paths(), [format!("/{path}")]);
}

fn proptest_config() -> ProptestConfig {
    ProptestConfig {
        cases: std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(512),
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(proptest_config())]

    #[test]
    fn classification_ignores_the_port(
        host in prop_oneof![
            Just("api.anthropic.com"),
            Just("api.openai.com"),
            Just("generativelanguage.googleapis.com"),
            Just("bedrock-runtime.us-east-1.amazonaws.com"),
            Just("example.com"),
        ],
        port in 1u16..,
        method in prop_oneof![Just("GET"), Just("POST"), Just("post")],
        path in prop::collection::vec("[a-z0-9:._-]{0,10}", 1..5),
    ) {
        let path = path.join("/");
        prop_assert_eq!(
            classify(&format!("{host}:{port}"), method, &path),
            classify(host, method, &path)
        );
    }

    #[test]
    fn provider_paths_with_dot_segments_are_never_metered_or_free(
        host in prop_oneof![
            Just("api.anthropic.com"),
            Just("api.openai.com"),
            Just("generativelanguage.googleapis.com"),
            Just("bedrock-runtime.us-east-1.amazonaws.com"),
            Just("myres.openai.azure.com"),
        ],
        before in prop::collection::vec("[a-z0-9]{1,8}", 0..3),
        dots in prop_oneof![Just(""), Just("."), Just("..")],
        after in prop::collection::vec("[a-z0-9:]{1,12}", 0..3),
    ) {
        let mut segments = before;
        segments.push(dots.to_string());
        segments.extend(after);
        let path = segments.join("/");
        let endpoint = classify(host, "POST", &path);
        prop_assert!(matches!(endpoint, Endpoint::Unmetered { .. }), "{path}: {endpoint:?}");
    }
}
