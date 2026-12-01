//! Token usage from LLM API responses: whole JSON bodies, server-sent event
//! streams, and bodies too large to buffer, of which only the head and tail
//! are kept.

use crate::network::provider::{self, TokenCounts};
use serde_json::Value;
use std::borrow::Cow;

/// Token usage extracted from one LLM API response.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MeteredUsage {
    /// Every billed input token, including prompt-cache writes and reads.
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cache_creation_tokens: u64,
    pub cache_read_tokens: u64,
    /// At the compiled-in prices; see [`Self::counts`] and [`Self::model`]
    /// to price it otherwise.
    pub cost_usd: f64,
    /// The token counts the response reported.
    pub counts: TokenCounts,
    /// The model it was priced at: the one the response names, else the
    /// hint.
    pub model: Option<String>,
}

impl MeteredUsage {
    /// Prompt and completion tokens together.
    pub fn total_tokens(&self) -> u64 {
        self.prompt_tokens.saturating_add(self.completion_tokens)
    }

    fn from_counts(counts: TokenCounts, model: Option<&str>) -> Option<Self> {
        if counts.is_empty() {
            return None;
        }
        Some(Self {
            prompt_tokens: counts.prompt_tokens(),
            completion_tokens: counts.output,
            cache_creation_tokens: counts.cache_creation,
            cache_read_tokens: counts.cache_read,
            cost_usd: provider::cost(&counts, model),
            counts,
            model: model.map(str::to_string),
        })
    }
}

/// $/1M (input, output) charged for a model; unknown models get the highest
/// known rate.
pub fn price_for(model: Option<&str>) -> (f64, f64) {
    provider::price_for(model, 0)
}

/// Usage from a complete JSON response body. Bodies without a usage block,
/// or with zero tokens, are not LLM responses and return None. A JSON array
/// (Gemini's non-SSE stream) is read like a stream of its elements.
pub fn extract_usage(body: &[u8]) -> Option<MeteredUsage> {
    extract_usage_with_model(body, None)
}

/// [`extract_usage`], pricing at `model_hint` when the response names no
/// model (Bedrock and Gemini name it in the URL instead).
pub fn extract_usage_with_model(body: &[u8], model_hint: Option<&str>) -> Option<MeteredUsage> {
    let value: Value = serde_json::from_slice(body).ok()?;
    if let Value::Array(events) = &value {
        let mut acc = SseUsage::default();
        events.iter().for_each(|event| acc.event(event));
        return acc.finish(model_hint);
    }
    let counts = provider::container_counts(&value)?;
    MeteredUsage::from_counts(counts, provider::container_model(&value).or(model_hint))
}

/// Usage from a complete server-sent event stream.
pub fn extract_usage_from_sse(body: &str) -> Option<MeteredUsage> {
    let mut acc = SseUsage::default();
    acc.absorb(body);
    acc.finish(None)
}

/// Usage from a response of which only `head` (the first bytes) and `tail`
/// (the last bytes) were kept. `complete` means `head` is the whole body.
pub fn extract_usage_from_parts(
    head: &[u8],
    tail: &[u8],
    complete: bool,
    event_stream: bool,
) -> Option<MeteredUsage> {
    extract_usage_from_parts_with_model(head, tail, complete, event_stream, None)
}

/// [`extract_usage_from_parts`], pricing at `model_hint` when the response
/// names no model.
pub fn extract_usage_from_parts_with_model(
    head: &[u8],
    tail: &[u8],
    complete: bool,
    event_stream: bool,
    model_hint: Option<&str>,
) -> Option<MeteredUsage> {
    if complete {
        let body = String::from_utf8_lossy(head);
        let mut acc = SseUsage::default();
        acc.absorb(&body);
        return if event_stream {
            acc.finish(model_hint)
        } else if serde_json::from_slice::<serde::de::IgnoredAny>(head).is_ok() {
            // A JSON document: only its top-level usage counts.
            extract_usage_with_model(head, model_hint)
        } else {
            // Not JSON: SSE sent with another content type, or JSON events
            // in binary frames.
            acc.finish(model_hint)
                .or_else(|| usage_from_json_parts(head, head, model_hint))
        };
    }
    // Events first, whatever the content type: the last usage of a stream's
    // tail lacks the input tokens its first event reported. JSON text has
    // no line starting with `data:`, so a JSON body finds no events.
    let mut acc = SseUsage::default();
    acc.absorb(&whole_lines(head, false, true));
    acc.absorb(&whole_lines(tail, true, false));
    let streamed = acc.finish(model_hint);
    if streamed.is_some() || event_stream {
        return streamed;
    }
    usage_from_json_parts(head, tail, model_hint)
}

/// A JSON body too large to keep whole, or one embedded in binary frames
/// (Bedrock's event stream): providers put the model near the start and the
/// usage at the end, so read the first model value of the head and the last
/// usage value of the tail.
fn usage_from_json_parts(
    head: &[u8],
    tail: &[u8],
    model_hint: Option<&str>,
) -> Option<MeteredUsage> {
    let counts = provider::USAGE_KEYS.iter().find_map(|key| {
        value_after_key(tail, key, true).and_then(|usage| provider::counts(&usage))
    })?;
    let model = provider::MODEL_KEYS
        .iter()
        .find_map(|key| value_after_key(head, key, false))
        .and_then(|v| v.as_str().map(str::to_string));
    MeteredUsage::from_counts(counts, model.as_deref().or(model_hint))
}

/// The JSON value following `"key":` in `buf`, the first or last such key.
/// A quote inside a JSON string is escaped, so `"key"` followed by a colon
/// only occurs as an object key.
fn value_after_key(buf: &[u8], key: &str, last: bool) -> Option<Value> {
    let pattern = format!("\"{key}\"");
    let pattern = pattern.as_bytes();
    let starts = buf
        .windows(pattern.len())
        .enumerate()
        .filter(|(_, w)| *w == pattern)
        .map(|(i, _)| i + pattern.len());
    // `i` ends a window of `buf`, so it is at most `buf.len()`.
    let parse_at = |i: usize| -> Option<Value> {
        let value = buf[i..].trim_ascii_start().strip_prefix(b":")?;
        serde_json::Deserializer::from_slice(value)
            .into_iter::<Value>()
            .next()?
            .ok()
    };
    let found: Vec<usize> = starts.collect();
    if last {
        found.into_iter().rev().find_map(parse_at)
    } else {
        found.into_iter().find_map(parse_at)
    }
}

/// `bytes` as text, without a partial first line (`drop_first`) or a partial
/// last line (`drop_last`), decoding invalid UTF-8 lossily: the cut points
/// of a head or tail fall anywhere, even inside a character.
fn whole_lines(bytes: &[u8], drop_first: bool, drop_last: bool) -> Cow<'_, str> {
    let mut slice = bytes;
    if drop_first {
        slice = match slice.iter().position(|b| *b == b'\n') {
            Some(i) => &slice[i + 1..],
            None => &[],
        };
    }
    if drop_last {
        slice = match slice.iter().rposition(|b| *b == b'\n') {
            Some(i) => &slice[..=i],
            None => &[],
        };
    }
    String::from_utf8_lossy(slice)
}

/// Usage accumulated over the events of a stream. Anthropic sends input
/// tokens in `message_start` (`message.usage`) and cumulative output in
/// `message_delta` (`usage`); OpenAI sends one final chunk with a top-level
/// `usage`; the Responses API sends `response.usage` when it completes.
#[derive(Default)]
struct SseUsage {
    counts: Option<TokenCounts>,
    model: Option<String>,
}

impl SseUsage {
    fn absorb(&mut self, text: &str) {
        for line in text.lines() {
            let Some(data) = line.strip_prefix("data:") else {
                continue;
            };
            let data = data.strip_prefix(' ').unwrap_or(data).trim_end();
            if data == "[DONE]" {
                continue;
            }
            if let Ok(event) = serde_json::from_str::<Value>(data) {
                self.event(&event);
            }
        }
    }

    fn event(&mut self, event: &Value) {
        for container in [Some(event), event.get("message"), event.get("response")]
            .into_iter()
            .flatten()
        {
            if let Some(model) = provider::container_model(container) {
                self.model = Some(model.to_string());
            }
            if let Some(counts) = provider::container_counts(container) {
                self.counts = Some(match self.counts {
                    Some(seen) => seen.max(counts),
                    None => counts,
                });
            }
        }
    }

    fn finish(self, model_hint: Option<&str>) -> Option<MeteredUsage> {
        MeteredUsage::from_counts(self.counts?, self.model.as_deref().or(model_hint))
    }
}

#[cfg(test)]
mod tests;
