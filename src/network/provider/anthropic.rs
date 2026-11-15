//! Anthropic Messages API: `usage` has `input_tokens`, `output_tokens` and
//! the prompt-cache counters.

use super::{LongContextPrice, ModelPrice, Provider, TokenCounts, u64_field};
use serde_json::Value;

/// Anthropic's Messages API, direct or through Bedrock and Vertex.
pub struct Anthropic;

impl Provider for Anthropic {
    fn counts(&self, usage: &Value) -> Option<TokenCounts> {
        let fields = [
            "input_tokens",
            "output_tokens",
            "cache_creation_input_tokens",
            "cache_read_input_tokens",
        ];
        if !fields.iter().any(|f| u64_field(usage, f).is_some()) {
            return None;
        }
        let field = |f| u64_field(usage, f).unwrap_or(0);
        let cache_creation = field("cache_creation_input_tokens");
        let cache_creation_1h = usage
            .pointer("/cache_creation/ephemeral_1h_input_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        Some(TokenCounts {
            input: field("input_tokens"),
            output: field("output_tokens"),
            cache_creation,
            cache_creation_1h: cache_creation_1h.min(cache_creation),
            cache_read: field("cache_read_input_tokens"),
        })
    }

    fn prices(&self) -> &'static [ModelPrice] {
        PRICES
    }
}

const fn flat(model: &'static str, input: f64, output: f64) -> ModelPrice {
    ModelPrice::flat(model, input, output)
}

/// $/1M tokens, list prices.
pub const PRICES: &[ModelPrice] = &[
    flat("claude-fable-5-1", 10.0, 50.0),
    flat("claude-fable-5", 10.0, 50.0),
    flat("claude-mythos-5-1", 10.0, 50.0),
    flat("claude-mythos-5", 10.0, 50.0),
    flat("claude-opus-5-5", 4.0, 20.0),
    flat("claude-opus-5", 5.0, 25.0),
    flat("claude-opus-4-8", 5.0, 25.0),
    flat("claude-opus-4-7", 5.0, 25.0),
    flat("claude-opus-4-6", 5.0, 25.0),
    flat("claude-opus-4-5", 5.0, 25.0),
    flat("claude-opus-4-1", 15.0, 75.0),
    flat("claude-opus-4-0", 15.0, 75.0),
    flat("claude-opus-4", 15.0, 75.0),
    flat("claude-3-opus", 15.0, 75.0),
    flat("claude-sonnet-5-5", 2.0, 10.0),
    flat("claude-sonnet-5", 2.0, 10.0),
    flat("claude-sonnet-4-6", 3.0, 15.0),
    flat("claude-sonnet-4-5", 3.0, 15.0),
    flat("claude-sonnet-4-0", 3.0, 15.0),
    flat("claude-sonnet-4", 3.0, 15.0),
    flat("claude-3-7-sonnet", 3.0, 15.0),
    flat("claude-3-5-sonnet", 3.0, 15.0),
    ModelPrice {
        model: "claude-haiku-5-5",
        input: 0.10,
        output: 0.50,
        long_context: Some(LongContextPrice {
            above_input_tokens: 100_000,
            input: 0.50,
            output: 2.50,
        }),
    },
    flat("claude-haiku-4-5", 1.0, 5.0),
    flat("claude-3-5-haiku", 0.80, 4.0),
    flat("claude-3-haiku", 0.25, 1.25),
];

#[cfg(test)]
mod tests;
