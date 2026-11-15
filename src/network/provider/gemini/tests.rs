use super::*;
use crate::network::provider::price_for;
use rstest::rstest;
use serde_json::json;

#[rstest]
#[case::thoughts_are_output_and_cached_tokens_are_reads(
    json!({
        "promptTokenCount": 100, "candidatesTokenCount": 20,
        "thoughtsTokenCount": 5, "cachedContentTokenCount": 40, "totalTokenCount": 125
    }),
    TokenCounts { input: 60, output: 25, cache_read: 40, ..TokenCounts::default() }
)]
#[case::tool_use_prompt_tokens_are_input(
    json!({"promptTokenCount": 10, "toolUsePromptTokenCount": 5, "candidatesTokenCount": 1}),
    TokenCounts { input: 15, output: 1, ..TokenCounts::default() }
)]
#[case::thoughts_only(
    json!({"thoughtsTokenCount": 8}),
    TokenCounts { output: 8, ..TokenCounts::default() }
)]
#[case::cached_tokens_never_exceed_the_prompt(
    json!({"promptTokenCount": 10, "cachedContentTokenCount": 25}),
    TokenCounts { cache_read: 10, ..TokenCounts::default() }
)]
#[case::a_cache_count_alone(
    json!({"cachedContentTokenCount": 25}),
    TokenCounts::default()
)]
fn usage_metadata_is_read_with_thoughts_as_output_and_cached_tokens_as_reads(
    #[case] usage: Value,
    #[case] counts: TokenCounts,
) {
    assert_eq!(Gemini.counts(&usage), Some(counts));
}

#[rstest]
#[case::anthropic_usage(json!({"input_tokens": 1}))]
#[case::counts_that_are_not_numbers(json!({"promptTokenCount": "1"}))]
fn usage_without_a_gemini_counter_is_not_gemini_usage(#[case] usage: Value) {
    assert_eq!(Gemini.counts(&usage), None);
}

#[test]
fn a_tiered_price_charges_its_long_context_rates_above_200k_prompt_tokens() {
    assert_eq!(
        tiered("gemini-x", 1.0, 2.0, (3.0, 4.0)),
        ModelPrice {
            model: "gemini-x",
            input: 1.0,
            output: 2.0,
            long_context: Some(LongContextPrice {
                above_input_tokens: 200_000,
                input: 3.0,
                output: 4.0,
            }),
        }
    );
}

/// The published long-context rates; the base rates are checked with every
/// other model's in tests/network_provider_prices.rs.
#[rstest]
#[case::gemini_3_pro_preview("gemini-3-pro-preview", (2.0, 12.0), (4.0, 18.0))]
#[case::gemini_2_5_pro("gemini-2.5-pro", (1.25, 10.0), (2.50, 15.0))]
fn a_pro_model_prompt_over_200k_tokens_is_charged_the_long_context_rates(
    #[case] model: &str,
    #[case] base: (f64, f64),
    #[case] long: (f64, f64),
) {
    assert_eq!(price_for(Some(model), 200_000), base);
    assert_eq!(price_for(Some(model), 200_001), long);
}
