use super::*;

#[test]
fn converse_usage_is_read() {
    let counts = BedrockConverse
        .counts(&serde_json::json!({
            "inputTokens": 10, "outputTokens": 3, "totalTokens": 13,
            "cacheReadInputTokens": 4, "cacheWriteInputTokens": 2
        }))
        .unwrap();
    assert_eq!(
        (
            counts.input,
            counts.output,
            counts.cache_read,
            counts.cache_creation
        ),
        (10, 3, 4, 2)
    );
    assert!(BedrockConverse.counts(&serde_json::json!({})).is_none());
}

#[test]
fn nova_models_are_priced_not_charged_the_fallback() {
    for id in ["amazon.nova-micro-v1:0", "us.amazon.nova-micro-v1:0"] {
        assert_eq!(super::super::price_for(Some(id), 0), (0.035, 0.14), "{id}");
    }
    assert_eq!(
        super::super::price_for(Some("us.amazon.nova-pro-v1:0"), 0),
        (0.80, 3.20)
    );
}
