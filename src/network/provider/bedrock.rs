//! Amazon Bedrock Converse: `usage` has `inputTokens`, `outputTokens` and
//! the prompt-cache counters. InvokeModel returns the model vendor's own
//! shape (Anthropic's for Claude), read by that vendor's provider.

use super::{ModelPrice, Provider, TokenCounts, u64_field};
use serde_json::Value;

pub struct BedrockConverse;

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

    /// Bedrock serves other vendors' models, priced under their own ids.
    fn prices(&self) -> &'static [ModelPrice] {
        &[]
    }
}

#[cfg(test)]
mod tests {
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
}
