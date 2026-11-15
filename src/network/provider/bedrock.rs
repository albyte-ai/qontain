//! Bedrock Converse: `usage` has `inputTokens`, `outputTokens` and
//! the prompt-cache counters. InvokeModel returns the model vendor's own
//! shape (Anthropic's for Claude), read by that vendor's provider.

use super::{ModelPrice, Provider, TokenCounts, u64_field};
use serde_json::Value;

/// Bedrock's Converse API.
pub struct BedrockConverse;

/// $/1M tokens, on-demand list prices (us-east-1).
const PRICES: &[ModelPrice] = &[
    ModelPrice::flat("amazon.nova-micro", 0.035, 0.14),
    ModelPrice::flat("amazon.nova-lite", 0.06, 0.24),
    ModelPrice::flat("amazon.nova-pro", 0.80, 3.20),
    ModelPrice::flat("amazon.nova-premier", 2.50, 12.50),
];

impl Provider for BedrockConverse {
    fn counts(&self, usage: &Value) -> Option<TokenCounts> {
        let fields = [
            "inputTokens",
            "outputTokens",
            "cacheReadInputTokens",
            "cacheWriteInputTokens",
        ];
        if !fields.iter().any(|f| u64_field(usage, f).is_some()) {
            return None;
        }
        let field = |f| u64_field(usage, f).unwrap_or(0);
        Some(TokenCounts {
            input: field("inputTokens"),
            output: field("outputTokens"),
            cache_creation: field("cacheWriteInputTokens"),
            cache_read: field("cacheReadInputTokens"),
            ..TokenCounts::default()
        })
    }

    /// Bedrock's own Nova models. Other vendors' models on Bedrock are priced
    /// under their own ids.
    fn prices(&self) -> &'static [ModelPrice] {
        PRICES
    }
}

#[cfg(test)]
mod tests;
