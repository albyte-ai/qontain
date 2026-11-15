//! Token usage read from LLM API responses: whole JSON bodies, event
//! streams, and bodies of which only the head and tail were kept.

use qontain::network::metering::{extract_usage, extract_usage_from_parts, extract_usage_from_sse};
use qontain::network::provider;
use rstest::rstest;

#[rstest]
#[case::anthropic(
    r#"{"id":"msg_01","model":"claude-sonnet-4-5","content":[{"type":"text","text":"hi"}],"usage":{"input_tokens":1000,"output_tokens":500}}"#,
    (1000, 500),
    (1000.0 * 3.0 + 500.0 * 15.0) / 1e6
)]
#[case::openai(
    r#"{"id":"chatcmpl-01","model":"gpt-4o","choices":[],"usage":{"prompt_tokens":2000,"completion_tokens":1000,"total_tokens":3000}}"#,
    (2000, 1000),
    (2000.0 * 2.5 + 1000.0 * 10.0) / 1e6
)]
fn a_json_response_is_metered_at_the_price_of_the_model_it_names(
    #[case] body: &str,
    #[case] tokens: (u64, u64),
    #[case] cost_usd: f64,
) {
    let usage = extract_usage(body.as_bytes()).expect("usage");
    assert_eq!((usage.prompt_tokens, usage.completion_tokens), tokens);
    assert_eq!(usage.total_tokens(), tokens.0 + tokens.1);
    assert!(
        (usage.cost_usd - cost_usd).abs() < 1e-12,
        "{}",
        usage.cost_usd
    );
}

#[rstest]
#[case::html("<html>hello</html>")]
#[case::json_without_usage(r#"{"data": [1,2,3]}"#)]
#[case::empty("")]
#[case::zero_tokens(r#"{"usage": {}}"#)]
fn a_body_without_token_usage_is_not_an_llm_response(#[case] body: &str) {
    assert_eq!(extract_usage(body.as_bytes()), None);
}

#[test]
fn prompt_cache_writes_and_reads_count_as_prompt_tokens() {
    let body = br#"{"model":"claude-sonnet-4-5","usage":{
        "input_tokens":100,"output_tokens":50,
        "cache_creation_input_tokens":1000,"cache_read_input_tokens":2000,
        "cache_creation":{"ephemeral_5m_input_tokens":600,"ephemeral_1h_input_tokens":400}}}"#;
    let usage = extract_usage(body).expect("usage");
    assert_eq!(usage.prompt_tokens, 3100);
    assert_eq!(usage.cache_creation_tokens, 1000);
    assert_eq!(usage.cache_read_tokens, 2000);
    assert_eq!(usage.completion_tokens, 50);
    assert_eq!(usage.counts.cache_creation_1h, 400);
    assert_eq!(usage.model.as_deref(), Some("claude-sonnet-4-5"));
    assert_eq!(
        usage.cost_usd,
        provider::cost(&usage.counts, Some("claude-sonnet-4-5"))
    );

    let served_from_the_cache = extract_usage(br#"{"usage":{"cache_read_input_tokens":10}}"#)
        .expect("a cached response still counts");
    assert_eq!(served_from_the_cache.total_tokens(), 10);
}

#[rstest]
#[case::anthropic_start_and_delta(
    concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":800,\"output_tokens\":1}}}\n",
        "\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"hi\"}}\n",
        "\n",
        "event: message_delta\n",
        "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":300}}\n",
        "\n",
        "event: message_stop\n",
        "data: {\"type\":\"message_stop\"}\n",
    ),
    (800, 300),
    (800.0 * 3.0 + 300.0 * 15.0) / 1e6
)]
#[case::data_lines_without_the_space_and_crlf(
    "data:{\"type\":\"message_start\",\"message\":{\"model\":\"claude-haiku-4-5\",\"usage\":{\"input_tokens\":5}}}\r\n\r\ndata:{\"type\":\"message_delta\",\"usage\":{\"output_tokens\":7}}\r\n",
    (5, 7),
    (5.0 * 1.0 + 7.0 * 5.0) / 1e6
)]
#[case::openai_top_level_usage_chunk(
    "data: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{}}],\"usage\":null}\n\n\
     data: {\"model\":\"gpt-4o\",\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":20}}\n\n\
     data: [DONE]\n\n",
    (10, 20),
    (10.0 * 2.5 + 20.0 * 10.0) / 1e6
)]
fn an_event_stream_is_metered_from_its_usage_events(
    #[case] body: &str,
    #[case] tokens: (u64, u64),
    #[case] cost_usd: f64,
) {
    let usage = extract_usage_from_sse(body).expect("usage");
    assert_eq!((usage.prompt_tokens, usage.completion_tokens), tokens);
    assert!(
        (usage.cost_usd - cost_usd).abs() < 1e-12,
        "{}",
        usage.cost_usd
    );
}

#[rstest]
#[case::only_pings("event: ping\ndata: {\"type\":\"ping\"}\n")]
#[case::empty("")]
#[case::not_an_event_stream("plain text, not sse")]
fn an_event_stream_without_usage_is_not_metered(#[case] body: &str) {
    assert_eq!(extract_usage_from_sse(body), None);
}

#[test]
fn input_from_the_head_and_output_from_the_tail_combine_once() {
    let head = b"data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-haiku-4-5\",\"usage\":{\"input_tokens\":900}}}\n\ndata: {\"type\":\"content_bl";
    let tail =
        b"ock_delta\"}\n\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":40}}\n\n";
    let usage = extract_usage_from_parts(head, tail, false, true).expect("usage");
    assert_eq!((usage.prompt_tokens, usage.completion_tokens), (900, 40));

    let seen_twice = extract_usage_from_parts(tail, tail, false, true).expect("usage");
    assert_eq!(
        seen_twice.completion_tokens, 40,
        "an event seen in both parts counted twice"
    );
}
