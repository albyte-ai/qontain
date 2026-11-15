use super::*;
use rstest::rstest;
use serde_json::json;

#[rstest]
#[case::both(json!({"prompt_tokens": 20, "completion_tokens": 3, "total_tokens": 23}), (20, 3))]
#[case::prompt_only(json!({"prompt_tokens": 20}), (20, 0))]
#[case::completion_only(json!({"completion_tokens": 3}), (0, 3))]
#[case::cached_prompt_tokens_stay_input(
    json!({"prompt_tokens": 20, "completion_tokens": 3, "prompt_tokens_details": {"cached_tokens": 15}}),
    (20, 3)
)]
fn chat_completions_usage_is_read_as_input_and_output(
    #[case] usage: Value,
    #[case] tokens: (u64, u64),
) {
    let expected = TokenCounts {
        input: tokens.0,
        output: tokens.1,
        ..TokenCounts::default()
    };
    assert_eq!(OpenAi.counts(&usage), Some(expected));
}

#[rstest]
#[case::anthropic_usage(json!({"input_tokens": 1, "output_tokens": 2}))]
#[case::counts_that_are_not_numbers(json!({"prompt_tokens": "1", "completion_tokens": null}))]
fn usage_without_prompt_or_completion_tokens_is_not_openai_usage(#[case] usage: Value) {
    assert_eq!(OpenAi.counts(&usage), None);
}

#[test]
fn a_flat_price_has_no_long_context_rates() {
    assert_eq!(
        flat("gpt-x", 1.0, 2.0),
        ModelPrice {
            model: "gpt-x",
            input: 1.0,
            output: 2.0,
            long_context: None,
        }
    );
}
