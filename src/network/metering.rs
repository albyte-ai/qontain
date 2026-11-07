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
    pub cost_usd: f64,
}

impl MeteredUsage {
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
        })
    }
}

/// $/1M (input, output) charged for a model; unknown models get the highest
/// known rate.
pub fn price_for(model: Option<&str>) -> (f64, f64) {
    provider::price_for(model, 0)
}

/// Usage from a complete JSON response body. Bodies without a `usage` block,
/// or with zero tokens, are not LLM responses and return None.
pub fn extract_usage(body: &[u8]) -> Option<MeteredUsage> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let counts = provider::counts(value.get("usage")?)?;
    MeteredUsage::from_counts(counts, value.get("model").and_then(Value::as_str))
}

/// Usage from a complete server-sent event stream.
pub fn extract_usage_from_sse(body: &str) -> Option<MeteredUsage> {
    let mut acc = SseUsage::default();
    acc.absorb(body);
    acc.finish()
}

/// Usage from a response of which only `head` (the first bytes) and `tail`
/// (the last bytes) were kept. `complete` means `head` is the whole body.
pub fn extract_usage_from_parts(
    head: &[u8],
    tail: &[u8],
    complete: bool,
    event_stream: bool,
) -> Option<MeteredUsage> {
    if complete {
        let body = String::from_utf8_lossy(head);
        return if event_stream {
            extract_usage_from_sse(&body)
        } else {
            extract_usage(head).or_else(|| extract_usage_from_sse(&body))
        };
    }
    if !event_stream && let Some(usage) = usage_from_json_parts(head, tail) {
        return Some(usage);
    }
    let mut acc = SseUsage::default();
    acc.absorb(&whole_lines(head, false, true));
    acc.absorb(&whole_lines(tail, true, false));
    acc.finish()
}

/// A JSON body too large to keep whole: providers put `model` near the start
/// and `usage` at the end, so read the first `"model"` value of the head and
/// the last `"usage"` value of the tail.
fn usage_from_json_parts(head: &[u8], tail: &[u8]) -> Option<MeteredUsage> {
    let usage = value_after_key(tail, "usage", true)?;
    let counts = provider::counts(&usage)?;
    let model = value_after_key(head, "model", false);
    MeteredUsage::from_counts(counts, model.as_ref().and_then(Value::as_str))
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
    let parse_at = |mut i: usize| -> Option<Value> {
        while buf.get(i)?.is_ascii_whitespace() {
            i += 1;
        }
        if *buf.get(i)? != b':' {
            return None;
        }
        serde_json::Deserializer::from_slice(&buf[i + 1..])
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
            if let Some(model) = container.get("model").and_then(Value::as_str) {
                self.model = Some(model.to_string());
            }
            if let Some(counts) = container.get("usage").and_then(provider::counts) {
                self.counts = Some(match self.counts {
                    Some(seen) => seen.max(counts),
                    None => counts,
                });
            }
        }
    }

    fn finish(self) -> Option<MeteredUsage> {
        MeteredUsage::from_counts(self.counts?, self.model.as_deref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_inside_strings_are_not_mistaken_for_usage() {
        let tail = br#"{"text":"say \"usage\": {\"input_tokens\": 9}","usage":{"input_tokens":3}}"#;
        let v = value_after_key(tail, "usage", true).unwrap();
        assert_eq!(v["input_tokens"], 3);
        assert!(value_after_key(b"\"usage\" 5", "usage", true).is_none());
    }

    #[test]
    fn whole_lines_drops_partial_lines_and_bad_utf8() {
        let bytes = b"tail of line\ndata: x\n\xe2\x82";
        assert_eq!(whole_lines(bytes, true, true), "data: x\n");
        assert_eq!(whole_lines(b"no newline", true, false), "");
        assert!(whole_lines(b"\xe2\x82 ok", false, false).contains("ok"));
    }
}
