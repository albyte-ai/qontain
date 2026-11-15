//! What tokens cost: the compiled-in price table, the highest known rate
//! for a model it does not list, prompt-cache rates, and price overrides
//! from a compose file or broker config, charged by the broker.

mod common {
    pub mod network;
    pub mod provider_broker;
}

use common::network::{AGENT, RunningBroker, loopback_policy, upstream_host};
use common::provider_broker::{Answer, scripted_upstream};
use qontain::network::provider::prices::{PriceMap, Prices};
use qontain::network::provider::{self, TokenCounts, price_for};
use qontain::spec::ComposeSpec;
use qontain::spec::broker::BrokerConfig;
use qontain::state::events::EventKind;
use rstest::rstest;

/// The highest input and output rates of any listed model.
const FALLBACK: (f64, f64) = (15.0, 75.0);

/// Every model in the price table, priced independently of the table.
const PUBLISHED: &[(&str, f64, f64)] = &[
    ("claude-fable-5-1", 10.0, 50.0),
    ("claude-fable-5", 10.0, 50.0),
    ("claude-mythos-5-1", 10.0, 50.0),
    ("claude-mythos-5", 10.0, 50.0),
    ("claude-opus-5-5", 4.0, 20.0),
    ("claude-opus-5", 5.0, 25.0),
    ("claude-opus-4-8", 5.0, 25.0),
    ("claude-opus-4-7", 5.0, 25.0),
    ("claude-opus-4-6", 5.0, 25.0),
    ("claude-opus-4-5", 5.0, 25.0),
    ("claude-opus-4-1", 15.0, 75.0),
    ("claude-opus-4-0", 15.0, 75.0),
    ("claude-opus-4", 15.0, 75.0),
    ("claude-3-opus", 15.0, 75.0),
    ("claude-sonnet-5-5", 2.0, 10.0),
    ("claude-sonnet-5", 2.0, 10.0),
    ("claude-sonnet-4-6", 3.0, 15.0),
    ("claude-sonnet-4-5", 3.0, 15.0),
    ("claude-sonnet-4-0", 3.0, 15.0),
    ("claude-sonnet-4", 3.0, 15.0),
    ("claude-3-7-sonnet", 3.0, 15.0),
    ("claude-3-5-sonnet", 3.0, 15.0),
    ("claude-haiku-5-5", 0.10, 0.50),
    ("claude-haiku-4-5", 1.0, 5.0),
    ("claude-3-5-haiku", 0.80, 4.0),
    ("claude-3-haiku", 0.25, 1.25),
    ("amazon.nova-micro", 0.035, 0.14),
    ("amazon.nova-lite", 0.06, 0.24),
    ("amazon.nova-pro", 0.80, 3.20),
    ("amazon.nova-premier", 2.50, 12.50),
    ("gpt-5", 1.25, 10.0),
    ("gpt-5-mini", 0.25, 2.0),
    ("gpt-5-nano", 0.05, 0.40),
    ("gpt-4.1", 2.0, 8.0),
    ("gpt-4.1-mini", 0.40, 1.60),
    ("gpt-4.1-nano", 0.10, 0.40),
    ("gpt-4o", 2.50, 10.0),
    ("gpt-4o-mini", 0.15, 0.60),
    ("o1", 15.0, 60.0),
    ("o3", 2.0, 8.0),
    ("o3-mini", 1.10, 4.40),
    ("o4-mini", 1.10, 4.40),
    ("gemini-3-pro-preview", 2.0, 12.0),
    ("gemini-2.5-pro", 1.25, 10.0),
    ("gemini-2.5-flash", 0.30, 2.50),
    ("gemini-2.5-flash-lite", 0.10, 0.40),
    ("gemini-2.0-flash", 0.10, 0.40),
    ("gemini-2.0-flash-lite", 0.075, 0.30),
];

#[test]
fn every_priced_model_has_its_published_price() {
    for (model, input, output) in PUBLISHED {
        assert_eq!(price_for(Some(model), 0), (*input, *output), "{model}");
    }
    let table: Vec<_> = provider::known_prices().map(|p| p.model).collect();
    for model in &table {
        assert!(
            PUBLISHED.iter().any(|(m, ..)| m == model),
            "{model} has no published price here"
        );
    }
    assert_eq!(table.len(), PUBLISHED.len(), "a model is listed twice");
}

#[rstest]
#[case::an_unlisted_model(Some("future-model-x"))]
#[case::an_unreleased_version_of_a_listed_family(Some("claude-opus-9"))]
#[case::no_model_named(None)]
fn a_model_without_a_price_is_charged_the_highest_known_rate(#[case] model: Option<&str>) {
    assert_eq!(price_for(model, 0), FALLBACK);
    assert_eq!(provider::fallback_price(), FALLBACK);
    let million_input = TokenCounts {
        input: 1_000_000,
        ..TokenCounts::default()
    };
    assert!((provider::cost(&million_input, model) - FALLBACK.0).abs() < 1e-9);
}

#[test]
fn a_dated_snapshot_is_priced_as_its_own_model_not_a_lookalike() {
    // A substring match once priced Sonnet 3.5 as Opus.
    assert_eq!(
        price_for(Some("claude-3-5-sonnet-20241022"), 0),
        (3.0, 15.0)
    );
}

#[test]
fn haiku_is_cheaper_than_opus() {
    let counts = TokenCounts {
        input: 1000,
        output: 1000,
        ..TokenCounts::default()
    };
    let haiku = provider::cost(&counts, Some("claude-3-5-haiku-20241022"));
    let opus = provider::cost(&counts, Some("claude-opus-4-1"));
    assert!(haiku < opus, "haiku {haiku}, opus {opus}");
}

#[rstest]
#[case::at_the_threshold(100_000, (0.10, 0.50))]
#[case::over_it(100_001, (0.50, 2.50))]
fn haiku_5_5_prompts_over_100k_tokens_use_the_long_context_rate(
    #[case] input_tokens: u64,
    #[case] rates: (f64, f64),
) {
    assert_eq!(price_for(Some("claude-haiku-5-5"), input_tokens), rates);
}

#[test]
fn prompt_cache_writes_cost_more_than_input_and_reads_less() {
    let counts = TokenCounts {
        input: 100,
        output: 50,
        cache_creation: 1000,
        cache_creation_1h: 400,
        cache_read: 2000,
    };
    // At $3 input and $15 output: five-minute writes at 1.25x, one-hour
    // writes at 2x, reads at 0.1x.
    let expected = (100.0 * 3.0 + 600.0 * 3.75 + 400.0 * 6.0 + 2000.0 * 0.3 + 50.0 * 15.0) / 1e6;
    let cost = provider::cost(&counts, Some("claude-sonnet-4-5"));
    assert!((cost - expected).abs() < 1e-12, "{cost}");
}

const PRICED_REQUEST: &str = r#"{"model":"claude-haiku-4-5","max_tokens":10}"#;
const MILLION_EACH: &str =
    r#"{"model":"claude-haiku-4-5","usage":{"input_tokens":1000000,"output_tokens":1000000}}"#;

#[rstest]
#[case::builtin(MILLION_EACH, "{}", "builtin", 1.0 + 5.0)]
#[case::an_override_by_prefix(
    MILLION_EACH,
    "\"claude-haiku-*\": {input_per_mtok: 0.5, output_per_mtok: 1.5}",
    "override",
    0.5 + 1.5
)]
#[case::an_unknown_model(
    r#"{"model":"nobody-knows","usage":{"input_tokens":1,"output_tokens":1}}"#,
    "{}",
    "fallback",
    (FALLBACK.0 + FALLBACK.1) / 1e6
)]
// Charged its estimate, priced at the model the request names.
#[case::an_unmetered_response(
    "not metered",
    "{}",
    "builtin",
    ((PRICED_REQUEST.len() / 4) as f64 * 1.0 + 10.0 * 5.0) / 1e6
)]
#[tokio::test]
async fn the_broker_charges_at_its_prices_and_the_event_names_their_source(
    #[case] response: &'static str,
    #[case] overrides: &str,
    #[case] source: &str,
    #[case] cost_usd: f64,
) {
    let upstream = scripted_upstream(move |_: &str| Answer::json(response)).await;
    let map: PriceMap = serde_yaml::from_str(overrides).expect("parse the overrides");
    let prices = Prices::from_maps(&[&map]).expect("valid overrides");
    let broker = RunningBroker::start(
        vec![loopback_policy(AGENT, &[upstream_host(upstream.addr)])],
        |b| b.with_prices(prices),
    )
    .await;
    let response = reqwest::Client::new()
        .post(broker.egress_url(&upstream_host(upstream.addr), "v1/messages"))
        .body(PRICED_REQUEST)
        .send()
        .await
        .expect("send through the broker");
    assert_eq!(response.status(), 200);
    response.bytes().await.expect("read the response");

    let event = broker
        .events()
        .into_iter()
        .find(|e| e.kind == EventKind::Egress)
        .expect("an egress event");
    assert_eq!(event.detail["price_source"], source);
    let charged = event.detail["cost_usd"].as_f64().expect("a cost");
    assert!((charged - cost_usd).abs() < 1e-9, "{charged}");
    assert!((broker.usage(AGENT).cost_usd - cost_usd).abs() < 1e-9);
}

const COMPOSE_WITH_PRICES: &str = "agents:\n  a:\n    image: busybox:latest\nprices:\n  my-model: {input_per_mtok: 1, output_per_mtok: 2}\n";

#[test]
fn compose_and_broker_config_prices_are_read() {
    let spec = ComposeSpec::parse(COMPOSE_WITH_PRICES).expect("a valid compose file");
    assert_eq!(spec.prices["my-model"].output_per_mtok, 2.0);
    let config = BrokerConfig::parse(
        "agents: []\nprices:\n  \"gpt-*\": {input_per_mtok: 1, output_per_mtok: 2, cache_read_per_mtok: 0.1}\n",
    )
    .expect("a valid broker config");
    assert_eq!(config.prices.len(), 1);
    assert_eq!(config.prices["gpt-*"].cache_read_per_mtok, Some(0.1));
}

#[rstest]
#[case::a_negative_rate(&COMPOSE_WITH_PRICES.replace("output_per_mtok: 2", "output_per_mtok: -2"))]
#[case::an_unknown_field(&COMPOSE_WITH_PRICES.replace("output_per_mtok", "output"))]
fn a_compose_file_with_invalid_prices_is_refused(#[case] compose: &str) {
    assert!(ComposeSpec::parse(compose).is_err());
}

#[test]
fn a_broker_config_pricing_every_model_with_a_bare_wildcard_is_refused() {
    let config = "prices:\n  \"*\": {input_per_mtok: 1, output_per_mtok: 1}\n";
    assert!(BrokerConfig::parse(config).is_err());
}
