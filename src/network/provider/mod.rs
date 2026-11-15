//! LLM provider response shapes and prices.
//!
//! A [`Provider`] reads token counts out of the `usage` object its API
//! returns. Prices are looked up by model id across every provider; unknown
//! models are charged the highest known rate so a budget is never
//! under-counted.

pub mod anthropic;
pub mod bedrock;
pub mod endpoints;
pub mod gemini;
pub mod openai;
pub mod prices;

use serde_json::Value;

/// Prices are in dollars per this many tokens.
pub const TOKENS_PER_PRICE_UNIT: f64 = 1_000_000.0;

/// Bedrock's cross-region inference profile prefixes, which name where a
/// request may run, not a different model.
const REGION_PREFIXES: [&str; 8] = [
    "us.", "us-gov.", "eu.", "apac.", "jp.", "au.", "ca.", "global.",
];
/// Anthropic's model ids on Bedrock and Vertex start with this.
const VENDOR_PREFIX: &str = "anthropic.";
/// The alias suffix that names a model's newest snapshot.
const LATEST_SUFFIX: &str = "-latest";
/// `YYYYMMDD`, a snapshot date written as one number.
const COMPACT_DATE_LEN: usize = 8;
const YEAR_LEN: usize = 4;
const MONTH_LEN: usize = 2;
const DAY_LEN: usize = 2;

/// Dollars per million tokens for one model id or alias.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ModelPrice {
    pub model: &'static str,
    pub input: f64,
    pub output: f64,
    /// Higher rates once a prompt exceeds this many input tokens.
    pub long_context: Option<LongContextPrice>,
}

/// The rates a model charges for a prompt over a size.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LongContextPrice {
    pub above_input_tokens: u64,
    pub input: f64,
    pub output: f64,
}

impl ModelPrice {
    /// A price with one rate whatever the prompt's size.
    pub const fn flat(model: &'static str, input: f64, output: f64) -> Self {
        Self {
            model,
            input,
            output,
            long_context: None,
        }
    }

    fn rates(&self, input_tokens: u64) -> (f64, f64) {
        match self.long_context {
            Some(long) if input_tokens > long.above_input_tokens => (long.input, long.output),
            _ => (self.input, self.output),
        }
    }
}

/// Tokens reported in one response.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TokenCounts {
    pub input: u64,
    pub output: u64,
    /// Input tokens written to the prompt cache (billed above base input).
    pub cache_creation: u64,
    /// The part of `cache_creation` written with the one-hour TTL.
    pub cache_creation_1h: u64,
    /// Input tokens read from the prompt cache (billed below base input).
    pub cache_read: u64,
}

impl TokenCounts {
    /// Every input token billed, cached or not.
    pub fn prompt_tokens(&self) -> u64 {
        self.input
            .saturating_add(self.cache_creation)
            .saturating_add(self.cache_read)
    }

    /// Whether no token was counted.
    pub fn is_empty(&self) -> bool {
        self.prompt_tokens() == 0 && self.output == 0
    }

    /// Field-wise maximum. Streamed usage is cumulative, so the largest value
    /// seen for each field is the final one, even if an event is seen twice.
    pub fn max(self, other: TokenCounts) -> TokenCounts {
        TokenCounts {
            input: self.input.max(other.input),
            output: self.output.max(other.output),
            cache_creation: self.cache_creation.max(other.cache_creation),
            cache_creation_1h: self.cache_creation_1h.max(other.cache_creation_1h),
            cache_read: self.cache_read.max(other.cache_read),
        }
    }
}

/// One provider's usage shape and price table.
pub trait Provider: Sync {
    /// Token counts from a `usage` object, if it has this provider's shape.
    fn counts(&self, usage: &Value) -> Option<TokenCounts>;
    fn prices(&self) -> &'static [ModelPrice];
}

/// Every provider whose responses the broker meters.
pub static PROVIDERS: [&dyn Provider; 4] = [
    &anthropic::Anthropic,
    &openai::OpenAi,
    &gemini::Gemini,
    &bedrock::BedrockConverse,
];

/// Keys a response puts its usage object under: `usage` (Anthropic, OpenAI,
/// Bedrock) or `usageMetadata` (Gemini).
pub const USAGE_KEYS: [&str; 2] = ["usage", "usageMetadata"];

/// Keys a response names its model under: `model`, or Gemini's
/// `modelVersion`.
pub const MODEL_KEYS: [&str; 2] = ["model", "modelVersion"];

/// Token counts from the usage object of a response (or stream event)
/// `container`, if it has one of a known shape.
pub fn container_counts(container: &Value) -> Option<TokenCounts> {
    USAGE_KEYS
        .iter()
        .filter_map(|k| container.get(*k))
        .find_map(counts)
}

/// The model a response (or stream event) `container` names.
pub fn container_model(container: &Value) -> Option<&str> {
    MODEL_KEYS
        .iter()
        .find_map(|k| container.get(*k).and_then(Value::as_str))
}

/// Token counts from a `usage` object of any known provider.
pub fn counts(usage: &Value) -> Option<TokenCounts> {
    PROVIDERS.iter().find_map(|p| p.counts(usage))
}

/// Every compiled-in model price.
pub fn known_prices() -> impl Iterator<Item = &'static ModelPrice> {
    PROVIDERS.iter().flat_map(|p| p.prices().iter())
}

/// Highest input and output rates of any known model.
pub fn fallback_price() -> (f64, f64) {
    known_prices().fold((0.0, 0.0), |(i, o), p| {
        let long = p.long_context.map_or((0.0, 0.0), |l| (l.input, l.output));
        (i.max(p.input).max(long.0), o.max(p.output).max(long.1))
    })
}

/// $/1M (input, output) for a model at the compiled-in prices, at a prompt
/// of `input_tokens`.
pub fn price_for(model: Option<&str>, input_tokens: u64) -> (f64, f64) {
    let rates = prices::Prices::builtin().rates(model, input_tokens);
    (rates.input, rates.output)
}

/// Dollar cost of `counts` on `model` at the compiled-in prices.
pub fn cost(counts: &TokenCounts, model: Option<&str>) -> f64 {
    prices::Prices::builtin().cost(counts, model).0
}

/// The price-table id for a model as an API reports it: lowercase, without
/// a platform prefix (`anthropic.`, `openai/`, `models/`, an ARN), a Bedrock
/// cross-region profile (`us.`, `eu.`, `apac.`, `global.`), a Bedrock
/// version (`-v1:0`), a Vertex `@` version, a `-latest` alias suffix or a
/// snapshot date.
pub fn normalize_model(model: &str) -> String {
    let mut id = model.trim().to_ascii_lowercase();
    if let Some((_, rest)) = id.rsplit_once('/') {
        id = rest.to_string();
    }
    for region in REGION_PREFIXES {
        if let Some(rest) = id.strip_prefix(region)
            && rest.contains('.')
        {
            id = rest.to_string();
            break;
        }
    }
    if let Some(rest) = id.strip_prefix(VENDOR_PREFIX) {
        id = rest.to_string();
    }
    if let Some((name, _)) = id.split_once('@') {
        id = name.to_string();
    }
    if let Some((name, version)) = id.rsplit_once("-v")
        && !version.is_empty()
        && version.bytes().all(|b| b.is_ascii_digit() || b == b':')
    {
        id = name.to_string();
    }
    if let Some(name) = id.strip_suffix(LATEST_SUFFIX) {
        id = name.to_string();
    }
    let is_digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    if let Some((name, date)) = id.rsplit_once('-')
        && is_digits(date, COMPACT_DATE_LEN)
    {
        id = name.to_string();
    }
    let parts: Vec<&str> = id.rsplitn(4, '-').collect();
    if let [day, month, year, name] = parts[..]
        && is_digits(year, YEAR_LEN)
        && is_digits(month, MONTH_LEN)
        && is_digits(day, DAY_LEN)
    {
        id = name.to_string();
    }
    id
}

/// `obj[key]` as a non-negative integer.
pub(crate) fn u64_field(obj: &Value, key: &str) -> Option<u64> {
    obj.get(key).and_then(Value::as_u64)
}

#[cfg(test)]
mod tests;
