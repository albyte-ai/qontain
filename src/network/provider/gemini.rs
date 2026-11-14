//! Gemini (Google AI and Vertex): `usageMetadata` has `promptTokenCount`
//! (cached tokens included), `candidatesTokenCount`, `thoughtsTokenCount`
//! (billed as output) and `cachedContentTokenCount`.

use super::{LongContextPrice, ModelPrice, Provider, TokenCounts, u64_field};
use serde_json::Value;

/// Google's Gemini API, on Google AI and on Vertex.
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

/// Gemini's pro models charge their long-context rates above this many
/// prompt tokens.
const LONG_CONTEXT_ABOVE_TOKENS: u64 = 200_000;

const fn tiered(model: &'static str, input: f64, output: f64, long: (f64, f64)) -> ModelPrice {
    ModelPrice {
        model,
        input,
        output,
        long_context: Some(LongContextPrice {
            above_input_tokens: LONG_CONTEXT_ABOVE_TOKENS,
            input: long.0,
            output: long.1,
        }),
    }
}

/// $/1M tokens, list prices.
pub const PRICES: &[ModelPrice] = &[
    tiered("gemini-3-pro-preview", 2.0, 12.0, (4.0, 18.0)),
    tiered("gemini-2.5-pro", 1.25, 10.0, (2.50, 15.0)),
    ModelPrice::flat("gemini-2.5-flash", 0.30, 2.50),
    ModelPrice::flat("gemini-2.5-flash-lite", 0.10, 0.40),
    ModelPrice::flat("gemini-2.0-flash", 0.10, 0.40),
    ModelPrice::flat("gemini-2.0-flash-lite", 0.075, 0.30),
];

#[cfg(test)]
mod tests;
