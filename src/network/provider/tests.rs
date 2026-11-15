use super::*;
use rstest::rstest;
use serde_json::json;

const LONG_CONTEXT_ABOVE: u64 = 1_000;

const TIERED: ModelPrice = ModelPrice {
    model: "tiered-model",
    input: 1.0,
    output: 2.0,
    long_context: Some(LongContextPrice {
        above_input_tokens: LONG_CONTEXT_ABOVE,
        input: 3.0,
        output: 4.0,
    }),
};

#[rstest]
#[case::lowercase_and_trimmed(" GPT-4o\n", "gpt-4o")]
#[case::an_arn_or_platform_path(
    "arn:aws:bedrock:us-east-1:1:inference-profile/global.anthropic.claude-opus-4-1-20250805-v1:0",
    "claude-opus-4-1"
)]
#[case::a_cross_region_profile("eu.amazon.nova-pro-v1:0", "amazon.nova-pro")]
#[case::a_region_like_start_without_a_vendor("us.nova", "us.nova")]
#[case::the_anthropic_vendor_prefix("anthropic.claude-3-haiku-20240307-v1:0", "claude-3-haiku")]
#[case::a_vertex_version("claude-3-7-sonnet@20250219", "claude-3-7-sonnet")]
#[case::a_bedrock_version_with_a_colon("amazon.nova-lite-v1:0", "amazon.nova-lite")]
#[case::a_bedrock_version_without_a_colon("amazon.nova-micro-v1", "amazon.nova-micro")]
#[case::a_name_ending_in_v_is_kept("model-v", "model-v")]
#[case::a_word_starting_with_v_is_kept("gpt-4o-vision", "gpt-4o-vision")]
#[case::a_latest_alias("claude-3-5-haiku-latest", "claude-3-5-haiku")]
#[case::a_compact_snapshot_date("claude-sonnet-4-5-20250929", "claude-sonnet-4-5")]
#[case::a_number_that_is_not_eight_digits("model-2025092", "model-2025092")]
#[case::a_dashed_snapshot_date("gpt-4.1-mini-2025-04-14", "gpt-4.1-mini")]
#[case::a_dashed_date_with_a_short_year("model-202-04-14", "model-202-04-14")]
#[case::a_dashed_date_with_a_short_month("model-2025-4-14", "model-2025-4-14")]
#[case::a_dashed_date_with_a_short_day("model-2025-04-1", "model-2025-04-1")]
#[case::a_dashed_date_that_is_not_digits("model-2025-0a-14", "model-2025-0a-14")]
#[case::version_numbers_are_kept("claude-opus-4-1", "claude-opus-4-1")]
fn a_model_id_normalizes_to_its_price_table_id(#[case] id: &str, #[case] expected: &str) {
    assert_eq!(normalize_model(id), expected);
}

#[rstest]
#[case::nothing(TokenCounts::default(), 0, true)]
#[case::output_only(TokenCounts { output: 1, ..TokenCounts::default() }, 0, false)]
#[case::input(TokenCounts { input: 2, ..TokenCounts::default() }, 2, false)]
#[case::cache_writes(TokenCounts { cache_creation: 3, cache_creation_1h: 3, ..TokenCounts::default() }, 3, false)]
#[case::cache_reads(TokenCounts { cache_read: 4, ..TokenCounts::default() }, 4, false)]
#[case::every_kind(TokenCounts { input: 1, output: 9, cache_creation: 10, cache_creation_1h: 0, cache_read: 100 }, 111, false)]
#[case::saturating(TokenCounts { input: u64::MAX, cache_read: 1, ..TokenCounts::default() }, u64::MAX, false)]
fn prompt_tokens_are_every_input_token_cached_or_not(
    #[case] counts: TokenCounts,
    #[case] prompt_tokens: u64,
    #[case] is_empty: bool,
) {
    assert_eq!(counts.prompt_tokens(), prompt_tokens);
    assert_eq!(counts.is_empty(), is_empty);
}

#[test]
fn the_maximum_of_two_counts_is_taken_field_by_field() {
    let a = TokenCounts {
        input: 1,
        output: 20,
        cache_creation: 3,
        cache_creation_1h: 40,
        cache_read: 5,
    };
    let b = TokenCounts {
        input: 10,
        output: 2,
        cache_creation: 30,
        cache_creation_1h: 4,
        cache_read: 50,
    };
    let max = TokenCounts {
        input: 10,
        output: 20,
        cache_creation: 30,
        cache_creation_1h: 40,
        cache_read: 50,
    };
    assert_eq!(a.max(b), max);
    assert_eq!(b.max(a), max);
}

#[rstest]
#[case::small(0, (1.0, 2.0))]
#[case::at_the_threshold(LONG_CONTEXT_ABOVE, (1.0, 2.0))]
#[case::over_the_threshold(LONG_CONTEXT_ABOVE + 1, (3.0, 4.0))]
fn long_context_rates_apply_only_to_prompts_over_the_threshold(
    #[case] input_tokens: u64,
    #[case] rates: (f64, f64),
) {
    assert_eq!(TIERED.rates(input_tokens), rates);
}

#[test]
fn a_flat_price_has_one_rate_whatever_the_prompt_size() {
    let flat = ModelPrice::flat("flat-model", 1.0, 2.0);
    assert_eq!(
        (flat.model, flat.input, flat.output, flat.long_context),
        ("flat-model", 1.0, 2.0, None)
    );
    assert_eq!(flat.rates(u64::MAX), (1.0, 2.0));
}

#[rstest]
#[case::anthropic_usage(json!({"usage": {"input_tokens": 1, "output_tokens": 2}}), Some((1, 2)))]
#[case::gemini_usage_metadata(
    json!({"usageMetadata": {"promptTokenCount": 3, "candidatesTokenCount": 4}}),
    Some((3, 4))
)]
#[case::an_unknown_usage_shape_then_a_known_one(
    json!({"usage": {"tokens": 9}, "usageMetadata": {"promptTokenCount": 5}}),
    Some((5, 0))
)]
#[case::an_unknown_usage_shape(json!({"usage": {"tokens": 9}}), None)]
#[case::a_negative_count(json!({"usage": {"input_tokens": -1}}), None)]
#[case::no_usage(json!({"model": "gpt-4o"}), None)]
fn a_container_reports_the_counts_of_its_first_known_usage_object(
    #[case] container: Value,
    #[case] tokens: Option<(u64, u64)>,
) {
    let counts = container_counts(&container);
    assert_eq!(counts.map(|c| (c.input, c.output)), tokens);
}

#[rstest]
#[case::model(json!({"model": "gpt-4o"}), Some("gpt-4o"))]
#[case::gemini_model_version(json!({"modelVersion": "gemini-2.5-pro"}), Some("gemini-2.5-pro"))]
#[case::model_first(json!({"modelVersion": "b", "model": "a"}), Some("a"))]
#[case::a_model_that_is_not_a_string(json!({"model": 1, "modelVersion": "b"}), Some("b"))]
#[case::none(json!({"id": "x"}), None)]
fn a_container_names_its_model_under_model_or_model_version(
    #[case] container: Value,
    #[case] model: Option<&str>,
) {
    assert_eq!(container_model(&container), model);
}

#[test]
fn the_fallback_price_is_the_highest_rate_of_any_model_at_any_prompt_size() {
    let (input, output) = fallback_price();
    assert!(known_prices().all(|p| {
        let long = p.long_context.map_or((0.0, 0.0), |l| (l.input, l.output));
        p.input.max(long.0) <= input && p.output.max(long.1) <= output
    }));
    assert!(known_prices().any(|p| p.input == input));
    assert!(known_prices().any(|p| p.output == output));
}

#[test]
fn a_cost_is_the_tokens_at_the_compiled_in_rates_of_the_model() {
    let counts = TokenCounts {
        input: 2_000_000,
        output: 1_000_000,
        ..TokenCounts::default()
    };
    let (input, output) = price_for(Some("gpt-4o"), 0);
    assert_eq!((input, output), (2.5, 10.0));
    assert_eq!(cost(&counts, Some("gpt-4o")), 2.0 * input + output);
    let (input, output) = fallback_price();
    assert_eq!(cost(&counts, None), 2.0 * input + output);
}

#[test]
fn a_large_prompt_is_priced_at_the_long_context_rates_of_its_model() {
    let tiered: Vec<_> = known_prices()
        .filter(|p| p.long_context.is_some())
        .collect();
    assert!(!tiered.is_empty(), "no model has long-context rates");
    for price in tiered {
        let long = price.long_context.expect("long-context rates");
        assert_eq!(
            price_for(Some(price.model), long.above_input_tokens + 1),
            (long.input, long.output),
            "{}",
            price.model
        );
        assert_eq!(
            price_for(Some(price.model), long.above_input_tokens),
            (price.input, price.output),
            "{}",
            price.model
        );
    }
}
