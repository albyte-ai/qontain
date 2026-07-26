use qontain::network::metering::{extract_usage, extract_usage_from_sse};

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
