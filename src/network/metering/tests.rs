use super::*;
use rstest::rstest;
use serde_json::json;

const HAIKU_4_5: &str = "claude-haiku-4-5";
const BEDROCK_HAIKU_4_5: &str = "us.anthropic.claude-haiku-4-5-20251001-v1:0";
const GEMINI_FLASH: &str = "gemini-2.5-flash";
const GEMINI_PRO: &str = "gemini-2.5-pro";

/// Dollars for `tokens` (input, output) at `model`'s compiled-in rates.
fn priced(model: &str, tokens: (u64, u64)) -> f64 {
    let (input, output) = price_for(Some(model));
    (tokens.0 as f64 * input + tokens.1 as f64 * output) / provider::TOKENS_PER_PRICE_UNIT
}

fn assert_metered(usage: Option<MeteredUsage>, tokens: (u64, u64), model: &str) {
    let usage = usage.expect("the response is metered");
    assert_eq!((usage.prompt_tokens, usage.completion_tokens), tokens);
    assert_eq!(usage.model.as_deref(), Some(model));
    let expected = priced(model, tokens);
    assert!(
        (usage.cost_usd - expected).abs() < 1e-12,
        "charged {}, expected {expected}",
        usage.cost_usd
    );
}

#[rstest]
#[case::the_last_one(br#"{"usage":{"n":1},"usage":{"n":2}}"#, true, Some(json!({"n": 2})))]
#[case::the_first_one(br#"{"usage":{"n":1},"usage":{"n":2}}"#, false, Some(json!({"n": 1})))]
#[case::not_one_inside_a_string(
    br#"{"text":"say \"usage\": {\"n\": 9}","usage":{"n":3}}"#,
    true,
    Some(json!({"n": 3}))
)]
#[case::whitespace_before_the_colon(b"\"usage\" \n : 4", true, Some(json!(4)))]
#[case::not_a_key_without_a_colon(b"\"usage\" 5", true, None)]
#[case::not_a_key_at_the_end_of_the_buffer(b"{\"usage\"  ", true, None)]
#[case::not_a_value_cut_off(br#""usage":{"n":"#, true, None)]
#[case::not_a_value_after_a_colon_at_the_end(b"\"usage\": ", true, None)]
#[case::an_earlier_one_when_the_last_is_cut_off(br#""usage":1,"usage":{"n""#, true, Some(json!(1)))]
fn the_value_after_a_key_is_the_chosen_complete_one(
    #[case] buf: &[u8],
    #[case] last: bool,
    #[case] expected: Option<Value>,
) {
    assert_eq!(value_after_key(buf, "usage", last), expected);
}

#[rstest]
#[case::a_gemini_body_names_its_model_version(
    br#"{"candidates":[],"usageMetadata":{"promptTokenCount":1000,"candidatesTokenCount":100},"modelVersion":"gemini-2.5-flash"}"#,
    None,
    (1000, 100),
    GEMINI_FLASH
)]
#[case::a_bedrock_converse_body_is_priced_at_the_hint(
    br#"{"output":{},"usage":{"inputTokens":3,"outputTokens":4}}"#,
    Some(BEDROCK_HAIKU_4_5),
    (3, 4),
    BEDROCK_HAIKU_4_5
)]
#[case::the_model_a_body_names_wins_over_the_hint(
    br#"{"model":"claude-haiku-4-5","usage":{"input_tokens":3,"output_tokens":4}}"#,
    Some(GEMINI_PRO),
    (3, 4),
    HAIKU_4_5
)]
#[case::a_json_array_is_read_like_a_stream_of_its_elements(
    br#"[{"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":1}},{"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":4}}]"#,
    Some(GEMINI_PRO),
    (5, 4),
    GEMINI_PRO
)]
fn a_json_body_is_metered_at_the_model_it_names_else_the_hint(
    #[case] body: &[u8],
    #[case] hint: Option<&str>,
    #[case] tokens: (u64, u64),
    #[case] model: &str,
) {
    assert_metered(extract_usage_with_model(body, hint), tokens, model);
}

#[rstest]
#[case::zero_counts(br#"{"model":"gpt-4o","usage":{"prompt_tokens":0,"completion_tokens":0}}"#)]
#[case::an_array_without_usage(br#"[{"candidates":[]}]"#)]
#[case::not_json(b"data: {\"usage\":{\"input_tokens\":1}}")]
fn a_body_that_reports_no_tokens_is_not_metered(#[case] body: &[u8]) {
    assert_eq!(extract_usage(body), None);
}

#[test]
fn a_known_model_is_priced_at_its_rates_and_an_unknown_one_at_the_highest() {
    assert_eq!(
        price_for(Some(HAIKU_4_5)),
        provider::price_for(Some(HAIKU_4_5), 0)
    );
    assert_ne!(price_for(Some(HAIKU_4_5)), provider::fallback_price());
    assert_eq!(price_for(Some("nobody-knows")), provider::fallback_price());
    assert_eq!(price_for(None), provider::fallback_price());
}

#[test]
fn total_tokens_saturate_instead_of_overflowing() {
    let usage = MeteredUsage {
        prompt_tokens: u64::MAX,
        completion_tokens: 1,
        ..MeteredUsage::default()
    };
    assert_eq!(usage.total_tokens(), u64::MAX);
}

#[test]
fn a_stream_skips_done_markers_other_lines_and_data_that_is_not_json() {
    let sse = "event: message_start\n\
               data: {\"message\":{\"model\":\"claude-haiku-4-5\",\"usage\":{\"input_tokens\":9}}}\n\
               data: not json\n\
               : a comment\n\
               data: {\"type\":\"ping\"}\n\
               data: {\"usage\":{\"output_tokens\":2}}\n\
               data: [DONE]\n";
    assert_metered(extract_usage_from_sse(sse), (9, 2), HAIKU_4_5);
}

#[test]
fn a_stream_without_usage_events_is_not_metered() {
    assert_eq!(
        extract_usage_from_sse("data: {\"model\":\"gpt-4o\"}\n\ndata: [DONE]\n"),
        None
    );
}

#[rstest]
#[case::a_complete_stream(true)]
#[case::a_stream_cut_in_the_middle(false)]
fn a_stream_is_priced_at_the_model_its_events_name_over_the_hint(#[case] complete: bool) {
    let sse = b"data: {\"response\":{\"model\":\"claude-haiku-4-5\",\"usage\":{\"input_tokens\":7,\"output_tokens\":1}}}\n\n";
    let usage = extract_usage_from_parts_with_model(sse, sse, complete, true, Some(GEMINI_PRO));
    assert_metered(usage, (7, 1), HAIKU_4_5);
}

#[test]
fn a_complete_stream_naming_no_model_is_priced_at_the_hint() {
    let sse = "data: {\"usageMetadata\":{\"promptTokenCount\":10,\"candidatesTokenCount\":1}}\n\n\
               data: {\"usageMetadata\":{\"promptTokenCount\":10,\"candidatesTokenCount\":7}}\n\n";
    let usage =
        extract_usage_from_parts_with_model(sse.as_bytes(), b"", true, true, Some(GEMINI_PRO));
    assert_metered(usage, (10, 7), GEMINI_PRO);
}

#[test]
fn only_the_top_level_usage_of_a_complete_json_body_counts() {
    let nested =
        br#"{"model":"claude-haiku-4-5","result":{"usage":{"input_tokens":9,"output_tokens":9}}}"#;
    assert_eq!(extract_usage_from_parts(nested, b"", true, false), None);

    let top_level = br#"{"model":"claude-haiku-4-5","usage":{"input_tokens":2,"output_tokens":3}}"#;
    assert_metered(
        extract_usage_from_parts(top_level, b"", true, false),
        (2, 3),
        HAIKU_4_5,
    );
}

#[test]
fn a_complete_event_stream_sent_as_another_content_type_is_metered() {
    let sse = b"data: {\"model\":\"claude-haiku-4-5\",\"usage\":{\"input_tokens\":4,\"output_tokens\":5}}\n\n";
    assert_metered(
        extract_usage_from_parts(sse, b"", true, false),
        (4, 5),
        HAIKU_4_5,
    );
}

#[test]
fn bedrock_usage_is_found_in_binary_event_stream_frames() {
    let mut body =
        b"\x00\x00\x01\x0b:event-type\x07\x00\x08metadata{\"metrics\":{\"latencyMs\":5},".to_vec();
    body.extend_from_slice(br#""usage":{"inputTokens":12,"outputTokens":30,"totalTokens":42}}"#);
    body.extend_from_slice(b"\x9a\x01\x02");
    let usage =
        extract_usage_from_parts_with_model(&body, &body, true, false, Some(BEDROCK_HAIKU_4_5));
    assert_metered(usage, (12, 30), BEDROCK_HAIKU_4_5);
}

#[test]
fn a_complete_body_that_is_neither_json_nor_a_stream_with_usage_is_not_metered() {
    assert_eq!(
        extract_usage_from_parts(b"<html>usage</html>", b"", true, false),
        None
    );
}

#[rstest]
#[case::the_head_names_the_model(
    br#"{"id":"x","model":"claude-haiku-4-5","content":[{"text":"aaaa"#,
    None,
    HAIKU_4_5
)]
#[case::the_head_names_no_model(
    br#"{"id":"x","content":[{"text":"aaaa"#,
    Some(GEMINI_PRO),
    GEMINI_PRO
)]
#[case::a_model_that_is_not_a_string_is_ignored(
    br#"{"id":"x","model":5,"content":[{"text":"aaaa"#,
    Some(GEMINI_PRO),
    GEMINI_PRO
)]
fn a_truncated_json_body_takes_its_model_from_the_head_and_usage_from_the_tail(
    #[case] head: &[u8],
    #[case] hint: Option<&str>,
    #[case] model: &str,
) {
    let tail = br#"aaaa"}],"usage":{"input_tokens":800,"output_tokens":60}}"#;
    assert_metered(
        extract_usage_from_parts_with_model(head, tail, false, false, hint),
        (800, 60),
        model,
    );
}

#[test]
fn a_truncated_json_body_whose_tail_has_no_complete_usage_is_not_metered() {
    let head =
        br#"{"model":"claude-haiku-4-5","usage":{"input_tokens":5,"output_tokens":5},"x":"aa"#;
    let tail = br#"aaaa"}],"usage":{"input_tokens":800,"outp"#;
    assert_eq!(extract_usage_from_parts(head, tail, false, false), None);
}

#[test]
fn a_truncated_event_stream_sent_as_another_content_type_is_read_from_its_whole_lines() {
    let head = b"data: {\"model\":\"claude-haiku-4-5\",\"usage\":{\"input_tokens\":70,\"output_tokens\":8}}\n\ndata: {\"partial";
    let tail = b"ial\":1}\n\ndata: [DONE]\n\n";
    assert_metered(
        extract_usage_from_parts(head, tail, false, false),
        (70, 8),
        HAIKU_4_5,
    );
}

#[test]
fn a_truncated_anthropic_stream_sent_as_another_content_type_keeps_its_input_tokens() {
    let head = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-haiku-4-5\",\"usage\":{\"input_tokens\":900,\"output_tokens\":1}}}\n\nevent: content_block_delta\ndata: {\"ty";
    let tail = b"pe\":\"text_delta\"}}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":40}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";
    assert_metered(
        extract_usage_from_parts(head, tail, false, false),
        (900, 40),
        HAIKU_4_5,
    );
}

#[test]
fn an_event_seen_in_both_the_head_and_the_tail_counts_once() {
    let head = b"data: {\"message\":{\"model\":\"claude-haiku-4-5\",\"usage\":{\"input_tokens\":900}}}\n\ndata: {\"usage\":{\"output_tokens\":40}}\n\ndata: {\"ty";
    let tail = b"\"usage\":{\"output_tokens\":40}}\n\ndata: {\"usage\":{\"output_tokens\":40}}\n";
    assert_metered(
        extract_usage_from_parts(head, tail, false, true),
        (900, 40),
        HAIKU_4_5,
    );
}

#[rstest]
#[case::both_partial_lines_dropped(b"tail of line\ndata: x\n\xe2\x82", true, true, "data: x\n")]
#[case::no_first_line_without_a_newline(b"no newline", true, false, "")]
#[case::no_last_line_without_a_newline(b"no newline", false, true, "")]
#[case::kept_whole(b"a\nb", false, false, "a\nb")]
#[case::a_cut_character_decoded_lossily(b"\xe2\x82 ok\n", false, true, "\u{FFFD} ok\n")]
fn whole_lines_keep_only_lines_the_cut_did_not_split(
    #[case] bytes: &[u8],
    #[case] drop_first: bool,
    #[case] drop_last: bool,
    #[case] expected: &str,
) {
    assert_eq!(whole_lines(bytes, drop_first, drop_last), expected);
}
