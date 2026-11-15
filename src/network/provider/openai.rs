//! OpenAI Chat Completions: `usage` has `prompt_tokens` (cached tokens
//! included, charged at the full rate) and `completion_tokens`.

use super::{ModelPrice, Provider, TokenCounts, u64_field};
use serde_json::Value;

/// OpenAI-shaped usage: OpenAI, Azure OpenAI, and Gemini's OpenAI endpoints.
pub struct OpenAi;

impl Provider for OpenAi {
    fn counts(&self, usage: &Value) -> Option<TokenCounts> {
        let prompt = u64_field(usage, "prompt_tokens");
        let completion = u64_field(usage, "completion_tokens");
        if prompt.is_none() && completion.is_none() {
            return None;
        }
        Some(TokenCounts {
            input: prompt.unwrap_or(0),
            output: completion.unwrap_or(0),
            ..TokenCounts::default()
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
    flat("gpt-5", 1.25, 10.0),
    flat("gpt-5-mini", 0.25, 2.0),
    flat("gpt-5-nano", 0.05, 0.40),
    flat("gpt-4.1", 2.0, 8.0),
    flat("gpt-4.1-mini", 0.40, 1.60),
    flat("gpt-4.1-nano", 0.10, 0.40),
    flat("gpt-4o", 2.50, 10.0),
    flat("gpt-4o-mini", 0.15, 0.60),
    flat("o1", 15.0, 60.0),
    flat("o3", 2.0, 8.0),
    flat("o3-mini", 1.10, 4.40),
    flat("o4-mini", 1.10, 4.40),
];

#[cfg(test)]
mod tests;
