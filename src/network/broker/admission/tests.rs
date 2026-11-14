use super::*;

fn generic(body: &[u8]) -> Estimate {
    estimate(body, &Endpoint::NotProvider, Prices::builtin())
}

#[test]
fn estimate_reads_the_output_limit_and_clamps_absurd_values() {
    let e = generic(br#"{"model":"claude-haiku-4-5","max_tokens":100}"#);
    assert_eq!(e.output_tokens, 100);
    assert!(e.generation);
    assert_eq!(e.model.as_deref(), Some("claude-haiku-4-5"));
    let expected = (e.input_tokens as f64 * 1.0 + 100.0 * 5.0) / 1e6;
    assert!((e.cost - expected).abs() < 1e-12);

    let e = generic(br#"{"max_completion_tokens":7}"#);
    assert_eq!(e.output_tokens, 7);
    assert!(!e.generation);

    let e = generic(format!(r#"{{"max_tokens":{}}}"#, u64::MAX).as_bytes());
    assert_eq!(e.output_tokens, MAX_OUTPUT_ESTIMATE);
    assert!(e.tokens() < u64::MAX);

    assert_eq!(generic(b"not json").output_tokens, DEFAULT_MAX_OUTPUT);
}

#[test]
fn the_endpoint_decides_whether_a_request_is_billed() {
    let gemini = Endpoint::Metered {
        provider: "gemini",
        model: Some("gemini-2.5-flash".into()),
    };
    let e = estimate(
        br#"{"generationConfig":{"maxOutputTokens":50}}"#,
        &gemini,
        Prices::builtin(),
    );
    assert!(
        e.generation,
        "a metered endpoint is billed without a body model"
    );
    assert_eq!(e.output_tokens, 50);
    assert_eq!(e.model.as_deref(), Some("gemini-2.5-flash"));
    let expected = (e.input_tokens as f64 * 0.30 + 50.0 * 2.50) / 1e6;
    assert!((e.cost - expected).abs() < 1e-12);

    let bedrock = Endpoint::Metered {
        provider: "bedrock",
        model: Some("m".into()),
    };
    assert_eq!(
        estimate(
            br#"{"inferenceConfig":{"maxTokens":9}}"#,
            &bedrock,
            Prices::builtin()
        )
        .output_tokens,
        9
    );
    let safe = Endpoint::Safe {
        provider: "anthropic",
    };
    assert!(!estimate(br#"{"model":"claude-haiku-4-5"}"#, &safe, Prices::builtin()).generation);
}
