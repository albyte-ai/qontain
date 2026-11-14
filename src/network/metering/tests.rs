use super::*;

#[test]
fn keys_inside_strings_are_not_mistaken_for_usage() {
    let tail = br#"{"text":"say \"usage\": {\"input_tokens\": 9}","usage":{"input_tokens":3}}"#;
    let v = value_after_key(tail, "usage", true).unwrap();
    assert_eq!(v["input_tokens"], 3);
    assert!(value_after_key(b"\"usage\" 5", "usage", true).is_none());
}

#[test]
fn gemini_bodies_streams_and_arrays_are_metered() {
    let body = br#"{"candidates":[],"usageMetadata":{"promptTokenCount":1000,"candidatesTokenCount":100},"modelVersion":"gemini-2.5-flash"}"#;
    let usage = extract_usage(body).unwrap();
    assert_eq!(usage.total_tokens(), 1100);
    assert!((usage.cost_usd - (1000.0 * 0.30 + 100.0 * 2.50) / 1e6).abs() < 1e-12);

    let sse = "data: {\"usageMetadata\":{\"promptTokenCount\":10,\"candidatesTokenCount\":1}}\n\n\
               data: {\"usageMetadata\":{\"promptTokenCount\":10,\"candidatesTokenCount\":7}}\n\n";
    let usage = extract_usage_from_parts_with_model(
        sse.as_bytes(),
        b"",
        true,
        true,
        Some("gemini-2.5-pro"),
    )
    .unwrap();
    assert_eq!(usage.completion_tokens, 7);
    assert!((usage.cost_usd - (10.0 * 1.25 + 7.0 * 10.0) / 1e6).abs() < 1e-12);

    let array = br#"[{"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":1}},{"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":4}}]"#;
    assert_eq!(extract_usage(array).unwrap().total_tokens(), 9);
}

#[test]
fn bedrock_usage_is_found_in_binary_event_stream_frames() {
    let mut body =
        b"\x00\x00\x01\x0b:event-type\x07\x00\x08metadata{\"metrics\":{\"latencyMs\":5},".to_vec();
    body.extend_from_slice(br#""usage":{"inputTokens":12,"outputTokens":30,"totalTokens":42}}"#);
    body.extend_from_slice(b"\x9a\x01\x02");
    let usage = extract_usage_from_parts_with_model(
        &body,
        &body,
        true,
        false,
        Some("us.anthropic.claude-haiku-4-5-20251001-v1:0"),
    )
    .unwrap();
    assert_eq!(usage.total_tokens(), 42);
    assert!((usage.cost_usd - (12.0 * 1.0 + 30.0 * 5.0) / 1e6).abs() < 1e-12);

    let converse = br#"{"output":{},"usage":{"inputTokens":3,"outputTokens":4}}"#;
    assert_eq!(
        extract_usage_with_model(converse, Some("x"))
            .unwrap()
            .total_tokens(),
        7
    );
}

#[test]
fn whole_lines_drops_partial_lines_and_bad_utf8() {
    let bytes = b"tail of line\ndata: x\n\xe2\x82";
    assert_eq!(whole_lines(bytes, true, true), "data: x\n");
    assert_eq!(whole_lines(b"no newline", true, false), "");
    assert!(whole_lines(b"\xe2\x82 ok", false, false).contains("ok"));
}
