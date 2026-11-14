use super::*;

#[test]
fn thoughts_are_output_and_cached_tokens_are_reads() {
    let counts = Gemini
        .counts(&serde_json::json!({
            "promptTokenCount": 100, "candidatesTokenCount": 20,
            "thoughtsTokenCount": 5, "cachedContentTokenCount": 40, "totalTokenCount": 125
        }))
        .unwrap();
    assert_eq!(counts.input, 60);
    assert_eq!(counts.cache_read, 40);
    assert_eq!(counts.output, 25);
    assert_eq!(counts.prompt_tokens(), 100);
    assert!(
        Gemini
            .counts(&serde_json::json!({"input_tokens": 1}))
            .is_none()
    );
}
