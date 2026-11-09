use qontain::network::metering::{
    extract_usage, extract_usage_from_parts, extract_usage_from_sse, price_for,
};
use qontain::network::provider;

#[test]
fn parses_anthropic_response() {
    let body = br#"{
        "id": "msg_01",
        "model": "claude-sonnet-4-5",
        "content": [{"type": "text", "text": "hi"}],
        "usage": {"input_tokens": 1000, "output_tokens": 500}
    }"#;

    let usage = extract_usage(body).unwrap();
    assert_eq!(usage.prompt_tokens, 1000);
    assert_eq!(usage.completion_tokens, 500);
    assert_eq!(usage.total_tokens(), 1500);
    // 1000 * $3/1M + 500 * $15/1M = 0.003 + 0.0075 = 0.0105
    assert!((usage.cost_usd - 0.0105).abs() < 1e-9);
}

#[test]
fn parses_openai_response() {
    let body = br#"{
        "id": "chatcmpl-01",
        "model": "gpt-4o",
        "choices": [],
        "usage": {"prompt_tokens": 2000, "completion_tokens": 1000, "total_tokens": 3000}
    }"#;

    let usage = extract_usage(body).unwrap();
    assert_eq!(usage.prompt_tokens, 2000);
    assert_eq!(usage.completion_tokens, 1000);
    // 2000 * $2.5/1M + 1000 * $10/1M = 0.005 + 0.01 = 0.015
    assert!((usage.cost_usd - 0.015).abs() < 1e-9);
}

#[test]
fn unknown_model_uses_conservative_fallback_price() {
    let body =
        br#"{"model": "future-model-x", "usage": {"input_tokens": 1000000, "output_tokens": 0}}"#;
    let usage = extract_usage(body).unwrap();
    // Fallback input price is $15/1M -> exactly $15 for 1M input tokens
    assert!((usage.cost_usd - 15.0).abs() < 1e-9);
}

#[test]
fn non_llm_traffic_returns_none() {
    assert!(extract_usage(b"<html>hello</html>").is_none());
    assert!(extract_usage(b"{\"data\": [1,2,3]}").is_none());
    assert!(extract_usage(b"").is_none());
    assert!(extract_usage(b"{\"usage\": {}}").is_none()); // zero tokens
}

#[test]
fn parses_anthropic_sse_stream() {
    let body = concat!(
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
    );

    let usage = extract_usage_from_sse(body).unwrap();
    assert_eq!(usage.prompt_tokens, 800);
    assert_eq!(usage.completion_tokens, 300);
    assert!(usage.cost_usd > 0.0);
}

#[test]
fn sse_without_usage_returns_none() {
    let body = "event: ping\ndata: {\"type\":\"ping\"}\n";
    assert!(extract_usage_from_sse(body).is_none());
    assert!(extract_usage_from_sse("").is_none());
    assert!(extract_usage_from_sse("plain text, not sse").is_none());
}

#[test]
fn haiku_is_cheaper_than_opus() {
    let haiku = extract_usage(
        br#"{"model": "claude-3-5-haiku-20241022", "usage": {"input_tokens": 1000, "output_tokens": 1000}}"#,
    )
    .unwrap();
    let opus = extract_usage(
        br#"{"model": "claude-opus-4-1", "usage": {"input_tokens": 1000, "output_tokens": 1000}}"#,
    )
    .unwrap();
    assert!(haiku.cost_usd < opus.cost_usd);
}

/// Every model in the price table, priced independently of the table.
const EXPECTED: &[(&str, f64, f64)] = &[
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
    for (model, input, output) in EXPECTED {
        assert_eq!(price_for(Some(model)), (*input, *output), "{model}");
    }
    let table: Vec<_> = provider::known_prices().map(|p| p.model).collect();
    assert_eq!(
        table.len(),
        EXPECTED.len(),
        "a table entry has no expected price"
    );
    for model in table {
        assert!(
            EXPECTED.iter().any(|(m, ..)| *m == model),
            "{model} untested"
        );
    }
}

#[test]
fn snapshots_and_platform_ids_price_as_their_model() {
    for (id, model) in [
        ("claude-3-5-sonnet-20241022", "claude-3-5-sonnet"),
        ("claude-3-5-sonnet-latest", "claude-3-5-sonnet"),
        ("claude-sonnet-4-5-20250929", "claude-sonnet-4-5"),
        ("claude-opus-4-1-20250805", "claude-opus-4-1"),
        ("claude-3-5-haiku-20241022", "claude-3-5-haiku"),
        (
            "anthropic.claude-3-5-sonnet-20240620-v1:0",
            "claude-3-5-sonnet",
        ),
        ("claude-opus-4-5@20251101", "claude-opus-4-5"),
        ("Claude-Haiku-4-5", "claude-haiku-4-5"),
        ("gpt-4o-2024-08-06", "gpt-4o"),
        ("gpt-4o-mini-2024-07-18", "gpt-4o-mini"),
        ("openai/gpt-4.1", "gpt-4.1"),
        ("o3-mini-2025-01-31", "o3-mini"),
    ] {
        assert_eq!(price_for(Some(id)), price_for(Some(model)), "{id}");
    }
    // A substring match once priced Sonnet 3.5 as Opus.
    assert_eq!(price_for(Some("claude-3-5-sonnet-20241022")), (3.0, 15.0));
    // Unknown models get the highest known rates.
    assert_eq!(price_for(Some("claude-opus-9")), (15.0, 75.0));
    assert_eq!(price_for(None), (15.0, 75.0));
}

#[test]
fn haiku_5_5_prompts_over_100k_tokens_use_the_long_context_rate() {
    assert_eq!(
        provider::price_for(Some("claude-haiku-5-5"), 100_000),
        (0.10, 0.50)
    );
    assert_eq!(
        provider::price_for(Some("claude-haiku-5-5"), 100_001),
        (0.50, 2.50)
    );
}

#[test]
fn prompt_cache_tokens_are_counted_and_priced() {
    let body = br#"{"model":"claude-sonnet-4-5","usage":{
        "input_tokens":100,"output_tokens":50,
        "cache_creation_input_tokens":1000,"cache_read_input_tokens":2000,
        "cache_creation":{"ephemeral_5m_input_tokens":600,"ephemeral_1h_input_tokens":400}}}"#;
    let usage = extract_usage(body).unwrap();
    assert_eq!(usage.prompt_tokens, 3100);
    assert_eq!(usage.cache_creation_tokens, 1000);
    assert_eq!(usage.cache_read_tokens, 2000);
    assert_eq!(usage.completion_tokens, 50);
    // input 100 at $3, writes 1000 at 1.25x (+0.75x for the 400 one-hour),
    // reads 2000 at 0.1x, output 50 at $15 (per million).
    let expected = (100.0 * 3.0 + 1000.0 * 3.75 + 400.0 * 2.25 + 2000.0 * 0.3 + 50.0 * 15.0) / 1e6;
    assert!(
        (usage.cost_usd - expected).abs() < 1e-12,
        "{}",
        usage.cost_usd
    );

    // A response served entirely from the cache still counts.
    let cached = extract_usage(br#"{"usage":{"cache_read_input_tokens":10}}"#).unwrap();
    assert_eq!(cached.total_tokens(), 10);
}

#[test]
fn sse_data_lines_may_omit_the_space() {
    let body = "data:{\"type\":\"message_start\",\"message\":{\"model\":\"claude-haiku-4-5\",\"usage\":{\"input_tokens\":5}}}\r\n\r\ndata:{\"type\":\"message_delta\",\"usage\":{\"output_tokens\":7}}\r\n";
    let usage = extract_usage_from_sse(body).unwrap();
    assert_eq!((usage.prompt_tokens, usage.completion_tokens), (5, 7));
}

#[test]
fn openai_stream_chunks_with_top_level_usage_are_metered() {
    let body = "data: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{}}],\"usage\":null}\n\n\
                data: {\"model\":\"gpt-4o\",\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":20}}\n\n\
                data: [DONE]\n\n";
    let usage = extract_usage_from_sse(body).unwrap();
    assert_eq!((usage.prompt_tokens, usage.completion_tokens), (10, 20));
    assert!((usage.cost_usd - (10.0 * 2.5 + 20.0 * 10.0) / 1e6).abs() < 1e-12);
}

#[test]
fn input_tokens_from_the_head_and_output_from_the_tail_combine() {
    let head = b"data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-haiku-4-5\",\"usage\":{\"input_tokens\":900}}}\n\ndata: {\"type\":\"content_bl";
    let tail =
        b"ock_delta\"}\n\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":40}}\n\n";
    let usage = extract_usage_from_parts(head, tail, false, true).unwrap();
    assert_eq!((usage.prompt_tokens, usage.completion_tokens), (900, 40));
    // The same events seen in both parts are not counted twice.
    let both = extract_usage_from_parts(tail, tail, false, true).unwrap();
    assert_eq!(both.completion_tokens, 40);
}
