use super::*;
use crate::network::provider::price_for;
use rstest::rstest;
use serde_json::json;

#[rstest]
#[case::every_counter(
    json!({
        "inputTokens": 10, "outputTokens": 3, "totalTokens": 13,
        "cacheReadInputTokens": 4, "cacheWriteInputTokens": 2
    }),
    TokenCounts { input: 10, output: 3, cache_creation: 2, cache_read: 4, ..TokenCounts::default() }
)]
#[case::output_only(json!({"outputTokens": 3}), TokenCounts { output: 3, ..TokenCounts::default() })]
#[case::a_cache_write_only(
    json!({"cacheWriteInputTokens": 6}),
    TokenCounts { cache_creation: 6, ..TokenCounts::default() }
)]
#[case::a_cache_read_only(
    json!({"cacheReadInputTokens": 5}),
    TokenCounts { cache_read: 5, ..TokenCounts::default() }
)]
fn converse_usage_is_read_with_its_prompt_cache_counters(
    #[case] usage: Value,
    #[case] counts: TokenCounts,
) {
    assert_eq!(BedrockConverse.counts(&usage), Some(counts));
}

#[rstest]
#[case::empty(json!({}))]
#[case::only_a_total(json!({"totalTokens": 13}))]
#[case::anthropic_usage(json!({"input_tokens": 1}))]
fn usage_without_a_converse_counter_is_not_converse_usage(#[case] usage: Value) {
    assert_eq!(BedrockConverse.counts(&usage), None);
}

#[rstest]
#[case::a_model_id("amazon.nova-micro-v1:0", (0.035, 0.14))]
#[case::a_cross_region_profile("us.amazon.nova-micro-v1:0", (0.035, 0.14))]
#[case::an_inference_profile_arn(
    "arn:aws:bedrock:us-east-1:1:inference-profile/us.amazon.nova-pro-v1:0",
    (0.80, 3.20)
)]
fn a_nova_model_id_as_bedrock_names_it_is_priced_not_charged_the_fallback(
    #[case] id: &str,
    #[case] rates: (f64, f64),
) {
    assert_eq!(price_for(Some(id), 0), rates);
}
