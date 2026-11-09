//! Price overrides: `~/.qontain/prices.yaml` and a compose file's or broker
//! config's top-level `prices:`, each a map of model id (or `prefix*`) to
//! dollars per million tokens. An override wins over the compiled-in
//! prices; the config's map wins over the file's.

use super::{TokenCounts, known_prices, normalize_model};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// What one model costs, in dollars per million tokens.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PriceOverride {
    pub input_per_mtok: f64,
    pub output_per_mtok: f64,
    /// Default: a tenth of `input_per_mtok`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read_per_mtok: Option<f64>,
    /// Five-minute prompt-cache writes. Default: 1.25 times
    /// `input_per_mtok`. One-hour writes cost 1.6 times this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_per_mtok: Option<f64>,
}

/// Model id or `prefix*` -> price.
pub type PriceMap = BTreeMap<String, PriceOverride>;

/// Prompt-cache writes cost 1.25x base input (2x for the one-hour TTL);
/// cache reads are charged at 0.1x, the highest read rate of any model.
const CACHE_WRITE: f64 = 1.25;
const CACHE_WRITE_1H: f64 = 2.0;
const CACHE_READ: f64 = 0.1;

/// Where a price came from, as the flight recorder names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PriceSource {
    /// The compiled-in table.
    Builtin,
    /// `prices.yaml` or a config's `prices:`.
    Override,
    /// No price for the model: the highest known rate.
    Fallback,
}

impl PriceSource {
    pub fn as_str(self) -> &'static str {
        match self {
            PriceSource::Builtin => "builtin",
            PriceSource::Override => "override",
            PriceSource::Fallback => "fallback",
        }
    }
}

/// Dollars per million tokens of each kind, for one model.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rates {
    pub input: f64,
    pub output: f64,
    pub cache_read: f64,
    pub cache_write: f64,
    pub cache_write_1h: f64,
    pub source: PriceSource,
}

impl Rates {
    fn from_input(input: f64, output: f64, source: PriceSource) -> Self {
        Self {
            input,
            output,
            cache_read: input * CACHE_READ,
            cache_write: input * CACHE_WRITE,
            cache_write_1h: input * CACHE_WRITE_1H,
            source,
        }
    }

    fn from_override(p: &PriceOverride) -> Self {
        let cache_write = p
            .cache_write_per_mtok
            .unwrap_or(p.input_per_mtok * CACHE_WRITE);
        Self {
            input: p.input_per_mtok,
            output: p.output_per_mtok,
            cache_read: p
                .cache_read_per_mtok
                .unwrap_or(p.input_per_mtok * CACHE_READ),
            cache_write,
            cache_write_1h: cache_write * (CACHE_WRITE_1H / CACHE_WRITE),
            source: PriceSource::Override,
        }
    }
}

/// The prices a broker charges at: the compiled-in table under overrides.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Prices {
    exact: HashMap<String, PriceOverride>,
    /// Longest prefix first.
    prefixes: Vec<(String, PriceOverride)>,
}

/// Every key usable and every rate finite and not negative.
pub fn validate_prices(map: &PriceMap) -> anyhow::Result<()> {
    for (key, price) in map {
        let name = key.strip_suffix('*').unwrap_or(key);
        if name.trim().is_empty() || name.contains('*') || name.trim() != name {
            anyhow::bail!("prices: {key:?} must be a model id, or a model id prefix ending in *");
        }
        for (field, value) in [
            ("input_per_mtok", Some(price.input_per_mtok)),
            ("output_per_mtok", Some(price.output_per_mtok)),
            ("cache_read_per_mtok", price.cache_read_per_mtok),
            ("cache_write_per_mtok", price.cache_write_per_mtok),
        ] {
            if let Some(v) = value
                && !(v.is_finite() && v >= 0.0)
            {
                anyhow::bail!("prices: {key}: {field} must be finite and not negative, got {v}");
            }
        }
    }
    Ok(())
}

impl Prices {
    /// The compiled-in prices only.
    pub fn builtin() -> &'static Prices {
        static BUILTIN: std::sync::OnceLock<Prices> = std::sync::OnceLock::new();
        BUILTIN.get_or_init(Prices::default)
    }

    /// Overrides from `maps`, a later map's entry replacing an earlier one's.
    pub fn from_maps(maps: &[&PriceMap]) -> anyhow::Result<Self> {
        let mut exact = HashMap::new();
        let mut prefixes: HashMap<String, PriceOverride> = HashMap::new();
        for map in maps {
            validate_prices(map)?;
            for (key, price) in *map {
                match key.strip_suffix('*') {
                    Some(prefix) => {
                        prefixes.insert(prefix.to_ascii_lowercase(), *price);
                    }
                    None => {
                        exact.insert(normalize_model(key), *price);
                    }
                }
            }
        }
        let mut prefixes: Vec<_> = prefixes.into_iter().collect();
        prefixes.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then(a.0.cmp(&b.0)));
        Ok(Self { exact, prefixes })
    }

    /// The overrides in `file` (a missing file has none) under those of a
    /// config's `prices:`.
    pub fn load(file: &std::path::Path, config: &PriceMap) -> anyhow::Result<Self> {
        let from_file = match std::fs::read_to_string(file) {
            Ok(text) if text.trim().is_empty() => PriceMap::new(),
            Ok(text) => serde_yaml::from_str(&text)
                .map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => PriceMap::new(),
            Err(e) => anyhow::bail!("cannot read {}: {e}", file.display()),
        };
        validate_prices(&from_file).map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?;
        Self::from_maps(&[&from_file, config])
    }

    /// [`Self::load`] with the state directory's `prices.yaml`.
    pub fn load_default(config: &PriceMap) -> anyhow::Result<Self> {
        Self::load(
            &crate::state::paths::qontain_dir()?.join("prices.yaml"),
            config,
        )
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.prefixes.is_empty()
    }

    fn override_for(&self, id: &str) -> Option<&PriceOverride> {
        self.exact.get(id).or_else(|| {
            self.prefixes
                .iter()
                .find(|(prefix, _)| id.starts_with(prefix.as_str()))
                .map(|(_, p)| p)
        })
    }

    /// The highest input and output rates of any model, compiled in or
    /// overridden.
    fn fallback(&self) -> Rates {
        let (input, output) = known_prices().fold((0.0f64, 0.0f64), |(i, o), p| {
            let long = p.long_context.map_or((0.0, 0.0), |l| (l.input, l.output));
            (i.max(p.input).max(long.0), o.max(p.output).max(long.1))
        });
        let (input, output) = self
            .exact
            .values()
            .chain(self.prefixes.iter().map(|(_, p)| p))
            .fold((input, output), |(i, o), p| {
                (i.max(p.input_per_mtok), o.max(p.output_per_mtok))
            });
        Rates::from_input(input, output, PriceSource::Fallback)
    }

    /// The rates for `model` at a prompt of `input_tokens`.
    pub fn rates(&self, model: Option<&str>, input_tokens: u64) -> Rates {
        let Some(id) = model.map(normalize_model) else {
            return self.fallback();
        };
        if let Some(p) = self.override_for(&id) {
            return Rates::from_override(p);
        }
        match known_prices().find(|p| p.model == id) {
            Some(p) => {
                let (input, output) = p.rates(input_tokens);
                Rates::from_input(input, output, PriceSource::Builtin)
            }
            None => self.fallback(),
        }
    }

    /// Dollar cost of `counts` on `model`, and where its price came from.
    pub fn cost(&self, counts: &TokenCounts, model: Option<&str>) -> (f64, PriceSource) {
        let r = self.rates(model, counts.prompt_tokens());
        let per_token = |n: u64, rate: f64| n as f64 * rate / 1_000_000.0;
        let cache_1h = counts.cache_creation_1h.min(counts.cache_creation);
        let cost = per_token(counts.input, r.input)
            + per_token(counts.cache_creation - cache_1h, r.cache_write)
            + per_token(cache_1h, r.cache_write_1h)
            + per_token(counts.cache_read, r.cache_read)
            + per_token(counts.output, r.output);
        (cost, r.source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(yaml: &str) -> PriceMap {
        serde_yaml::from_str(yaml).unwrap()
    }

    #[test]
    fn overrides_win_and_prefixes_match_the_longest() {
        let prices = Prices::from_maps(&[&map(
            "claude-haiku-4-5: {input_per_mtok: 2, output_per_mtok: 8}\n\
             \"my-*\": {input_per_mtok: 1, output_per_mtok: 1}\n\
             \"my-big-*\": {input_per_mtok: 3, output_per_mtok: 4, cache_read_per_mtok: 0.5, cache_write_per_mtok: 5}\n",
        )])
        .unwrap();
        let r = prices.rates(Some("anthropic.claude-haiku-4-5-20251001-v1:0"), 0);
        assert_eq!(
            (r.input, r.output, r.source),
            (2.0, 8.0, PriceSource::Override)
        );
        assert_eq!(r.cache_read, 0.2);
        assert_eq!(r.cache_write, 2.5);
        let r = prices.rates(Some("My-Big-Model"), 0);
        assert_eq!((r.input, r.cache_read, r.cache_write), (3.0, 0.5, 5.0));
        assert_eq!(r.cache_write_1h, 8.0);
        assert_eq!(prices.rates(Some("my-small"), 0).input, 1.0);

        let builtin = prices.rates(Some("gpt-4o"), 0);
        assert_eq!(builtin.source, PriceSource::Builtin);
        assert_eq!(
            (builtin.input, builtin.output),
            super::super::price_for(Some("gpt-4o"), 0)
        );
        let unknown = prices.rates(Some("nobody-knows"), 0);
        assert_eq!(unknown.source, PriceSource::Fallback);
        assert_eq!(
            (unknown.input, unknown.output),
            super::super::fallback_price()
        );
        assert_eq!(prices.rates(None, 0).source, PriceSource::Fallback);
    }

    #[test]
    fn an_expensive_override_raises_the_fallback() {
        let prices =
            Prices::from_maps(&[&map("x: {input_per_mtok: 1000, output_per_mtok: 2000}")]).unwrap();
        let r = prices.rates(Some("unknown"), 0);
        assert_eq!((r.input, r.output), (1000.0, 2000.0));
    }

    #[test]
    fn the_cost_formula_matches_the_builtin_one() {
        let counts = TokenCounts {
            input: 1000,
            output: 500,
            cache_creation: 300,
            cache_creation_1h: 100,
            cache_read: 2000,
        };
        let (cost, source) = Prices::builtin().cost(&counts, Some("claude-sonnet-4-5"));
        assert_eq!(source, PriceSource::Builtin);
        let expected =
            (1000.0 * 3.0 + 200.0 * 3.75 + 100.0 * 6.0 + 2000.0 * 0.3 + 500.0 * 15.0) / 1e6;
        assert!((cost - expected).abs() < 1e-12, "{cost} {expected}");
        let prices = Prices::from_maps(&[&map(
            "m: {input_per_mtok: 1, output_per_mtok: 2, cache_read_per_mtok: 0.5, cache_write_per_mtok: 10}",
        )])
        .unwrap();
        let (cost, source) = prices.cost(&counts, Some("m"));
        assert_eq!(source, PriceSource::Override);
        let expected =
            (1000.0 * 1.0 + 200.0 * 10.0 + 100.0 * 16.0 + 2000.0 * 0.5 + 500.0 * 2.0) / 1e6;
        assert!((cost - expected).abs() < 1e-12, "{cost} {expected}");
    }

    #[test]
    fn maps_are_validated_and_later_maps_win() {
        for (yaml, needle) in [
            (
                "m: {input_per_mtok: -1, output_per_mtok: 1}",
                "not negative",
            ),
            ("m: {input_per_mtok: .nan, output_per_mtok: 1}", "finite"),
            (
                "m: {input_per_mtok: 1, output_per_mtok: 1, cache_read_per_mtok: .inf}",
                "finite",
            ),
            ("\"*\": {input_per_mtok: 1, output_per_mtok: 1}", "model id"),
            (
                "\"a*b\": {input_per_mtok: 1, output_per_mtok: 1}",
                "model id",
            ),
        ] {
            let err = validate_prices(&map(yaml)).unwrap_err().to_string();
            assert!(err.contains(needle), "{yaml}: {err}");
        }
        let unknown = serde_yaml::from_str::<PriceMap>("m: {input_per_mtok: 1, output: 1}");
        assert!(unknown.unwrap_err().to_string().contains("output"));

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("prices.yaml");
        assert!(Prices::load(&file, &PriceMap::new()).unwrap().is_empty());
        std::fs::write(
            &file,
            "m: {input_per_mtok: 1, output_per_mtok: 1}\nn: {input_per_mtok: 7, output_per_mtok: 7}\n",
        )
        .unwrap();
        let prices =
            Prices::load(&file, &map("m: {input_per_mtok: 9, output_per_mtok: 9}")).unwrap();
        assert_eq!(prices.rates(Some("m"), 0).input, 9.0);
        assert_eq!(prices.rates(Some("n"), 0).input, 7.0);
        std::fs::write(&file, "m: {input_per_mtok: x}").unwrap();
        let err = Prices::load(&file, &PriceMap::new())
            .unwrap_err()
            .to_string();
        assert!(err.contains("prices.yaml"), "{err}");
    }
}
