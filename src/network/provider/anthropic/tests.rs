use super::*;
use rstest::rstest;
use serde_json::json;

#[rstest]
#[case::every_counter(
    json!({
        "input_tokens": 100, "output_tokens": 50,
        "cache_creation_input_tokens": 1000, "cache_read_input_tokens": 2000,
        "cache_creation": {"ephemeral_5m_input_tokens": 600, "ephemeral_1h_input_tokens": 400}
    }),
    TokenCounts { input: 100, output: 50, cache_creation: 1000, cache_creation_1h: 400, cache_read: 2000 }
)]
#[case::output_only(
    json!({"output_tokens": 7}),
    TokenCounts { output: 7, ..TokenCounts::default() }
)]
#[case::a_cache_read_only(
    json!({"cache_read_input_tokens": 10}),
    TokenCounts { cache_read: 10, ..TokenCounts::default() }
)]
#[case::cache_writes_without_a_ttl_breakdown(
    json!({"input_tokens": 1, "cache_creation_input_tokens": 30}),
    TokenCounts { input: 1, cache_creation: 30, ..TokenCounts::default() }
)]
#[case::one_hour_writes_never_exceed_all_writes(
    json!({"cache_creation_input_tokens": 30, "cache_creation": {"ephemeral_1h_input_tokens": 99}}),
    TokenCounts { cache_creation: 30, cache_creation_1h: 30, ..TokenCounts::default() }
)]
fn messages_usage_is_read_with_its_prompt_cache_counters(
    #[case] usage: Value,
    #[case] counts: TokenCounts,
) {
    assert_eq!(Anthropic.counts(&usage), Some(counts));
}

#[rstest]
#[case::openai_usage(json!({"prompt_tokens": 1, "completion_tokens": 2}))]
#[case::only_a_ttl_breakdown(json!({"cache_creation": {"ephemeral_1h_input_tokens": 5}}))]
#[case::counts_that_are_not_numbers(json!({"input_tokens": "5", "output_tokens": -1}))]
#[case::not_an_object(json!(5))]
fn usage_without_a_messages_counter_is_not_anthropic_usage(#[case] usage: Value) {
    assert_eq!(Anthropic.counts(&usage), None);
}

#[test]
fn a_flat_price_has_no_long_context_rates() {
    assert_eq!(
        flat("claude-x", 1.0, 2.0),
        ModelPrice {
            model: "claude-x",
            input: 1.0,
            output: 2.0,
            long_context: None,
        }
    );
}
