use serde::Deserialize;

/// Token usage extracted from one LLM API response body.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MeteredUsage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cost_usd: f64,
}

impl MeteredUsage {
    pub fn total_tokens(&self) -> u64 {
        self.prompt_tokens + self.completion_tokens
    }
}

/// Anthropic Messages API: {"usage":{"input_tokens":N,"output_tokens":N}}
#[derive(Deserialize)]
struct AnthropicBody {
    usage: AnthropicUsage,
    #[serde(default)]
    model: Option<String>,
}

#[derive(Deserialize)]
struct AnthropicUsage {
    #[serde(default)]
    input_tokens: u64,
    #[serde(default)]
    output_tokens: u64,
}

/// OpenAI-style: {"usage":{"prompt_tokens":N,"completion_tokens":N}}
#[derive(Deserialize)]
struct OpenAiBody {
    usage: OpenAiUsage,
    #[serde(default)]
    model: Option<String>,
}

#[derive(Deserialize)]
struct OpenAiUsage {
    #[serde(default)]
    prompt_tokens: u64,
    #[serde(default)]
    completion_tokens: u64,
}

/// Conservative $/1M-token price table used for cost ceilings. Unknown
/// models fall back to the most expensive known rate so a budget can never
/// be silently under-counted.
const PRICE_TABLE: &[(&str, f64, f64)] = &[
    // (model substring, input $/1M, output $/1M)
    ("claude-3-5-haiku", 0.80, 4.00),
    ("claude-haiku", 1.00, 5.00),
    ("claude-sonnet", 3.00, 15.00),
    ("claude-opus", 15.00, 75.00),
    ("gpt-4o-mini", 0.15, 0.60),
    ("gpt-4o", 2.50, 10.00),
    ("gpt-4.1", 2.00, 8.00),
];

const FALLBACK_PRICE: (f64, f64) = (15.00, 75.00);

fn price_for(model: Option<&str>) -> (f64, f64) {
    if let Some(model) = model {
        for (substr, input, output) in PRICE_TABLE {
            if model.contains(substr) {
                return (*input, *output);
            }
        }
    }
    FALLBACK_PRICE
}

fn cost(prompt_tokens: u64, completion_tokens: u64, model: Option<&str>) -> f64 {
    let (in_price, out_price) = price_for(model);
    (prompt_tokens as f64 * in_price + completion_tokens as f64 * out_price) / 1_000_000.0
}

/// Extract token usage from an LLM API response body, if it is one.
/// Non-LLM traffic (or streaming chunks without a usage block) returns None
/// and is passed through unmetered — it still counts toward byte totals.
pub fn extract_usage(body: &[u8]) -> Option<MeteredUsage> {
    // Anthropic first (input_tokens/output_tokens are distinctive)
    if let Ok(parsed) = serde_json::from_slice::<AnthropicBody>(body) {
        let usage = MeteredUsage {
            prompt_tokens: parsed.usage.input_tokens,
            completion_tokens: parsed.usage.output_tokens,
            cost_usd: cost(
                parsed.usage.input_tokens,
                parsed.usage.output_tokens,
                parsed.model.as_deref(),
            ),
        };
        if usage.total_tokens() > 0 {
            return Some(usage);
        }
    }

    if let Ok(parsed) = serde_json::from_slice::<OpenAiBody>(body) {
        let usage = MeteredUsage {
            prompt_tokens: parsed.usage.prompt_tokens,
            completion_tokens: parsed.usage.completion_tokens,
            cost_usd: cost(
                parsed.usage.prompt_tokens,
                parsed.usage.completion_tokens,
                parsed.model.as_deref(),
            ),
        };
        if usage.total_tokens() > 0 {
            return Some(usage);
        }
    }

    None
}

/// Extract usage from Anthropic SSE streaming responses. The final
/// `message_delta` event carries cumulative output tokens; `message_start`
/// carries input tokens.
pub fn extract_usage_from_sse(body: &str) -> Option<MeteredUsage> {
    let mut prompt_tokens = 0u64;
    let mut completion_tokens = 0u64;
    let mut model: Option<String> = None;
    let mut found = false;

    for line in body.lines() {
        let Some(data) = line.strip_prefix("data: ") else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(data) else {
            continue;
        };

        if let Some(message) = value.get("message") {
            if let Some(m) = message.get("model").and_then(|m| m.as_str()) {
                model = Some(m.to_string());
            }
            if let Some(input) = message
                .pointer("/usage/input_tokens")
                .and_then(|v| v.as_u64())
            {
                prompt_tokens = input;
                found = true;
            }
        }

        if let Some(output) = value
            .pointer("/usage/output_tokens")
            .and_then(|v| v.as_u64())
        {
            completion_tokens = completion_tokens.max(output);
            found = true;
        }
    }

    if !found {
        return None;
    }

    Some(MeteredUsage {
        prompt_tokens,
        completion_tokens,
        cost_usd: cost(prompt_tokens, completion_tokens, model.as_deref()),
    })
}
