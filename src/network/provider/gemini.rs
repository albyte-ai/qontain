//! Gemini (Google AI and Vertex): `usageMetadata` has `promptTokenCount`
//! (cached tokens included), `candidatesTokenCount`, `thoughtsTokenCount`
//! (billed as output) and `cachedContentTokenCount`.

use super::{LongContextPrice, ModelPrice, Provider, TokenCounts, u64_field};
use serde_json::Value;

pub struct Gemini;

impl Provider for Gemini {
    fn counts(&self, usage: &Value) -> Option<TokenCounts> {
        let fields = [
            "promptTokenCount",
            "candidatesTokenCount",
            "thoughtsTokenCount",
            "toolUsePromptTokenCount",
            "cachedContentTokenCount",
        ];
        if !fields.iter().any(|f| u64_field(usage, f).is_some()) {
            return None;
        }
        let field = |f| u64_field(usage, f).unwrap_or(0);
        let prompt = field("promptTokenCount").saturating_add(field("toolUsePromptTokenCount"));
        let cached = field("cachedContentTokenCount").min(prompt);
        Some(TokenCounts {
            input: prompt - cached,
            output: field("candidatesTokenCount").saturating_add(field("thoughtsTokenCount")),
            cache_read: cached,
            ..TokenCounts::default()
        })
    }

    fn prices(&self) -> &'static [ModelPrice] {
        PRICES
    }
}

const fn tiered(model: &'static str, input: f64, output: f64, long: (f64, f64)) -> ModelPrice {
    ModelPrice {
        model,
        input,
        output,
        long_context: Some(LongContextPrice {
            above_input_tokens: 200_000,
            input: long.0,
            output: long.1,
        }),
    }
}

pub const PRICES: &[ModelPrice] = &[
    tiered("gemini-3-pro-preview", 2.0, 12.0, (4.0, 18.0)),
    tiered("gemini-2.5-pro", 1.25, 10.0, (2.50, 15.0)),
    ModelPrice::flat("gemini-2.5-flash", 0.30, 2.50),
    ModelPrice::flat("gemini-2.5-flash-lite", 0.10, 0.40),
    ModelPrice::flat("gemini-2.0-flash", 0.10, 0.40),
    ModelPrice::flat("gemini-2.0-flash-lite", 0.075, 0.30),
];

#[cfg(test)]
mod tests {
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
}
