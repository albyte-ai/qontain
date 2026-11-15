use super::*;
use crate::network::provider::{fallback_price, price_for};
use rstest::rstest;

const OVERRIDES: &str = "claude-haiku-4-5: {input_per_mtok: 2, output_per_mtok: 8}\n\
     \"my-*\": {input_per_mtok: 1, output_per_mtok: 1}\n\
     \"My-Big-*\": {input_per_mtok: 3, output_per_mtok: 4, cache_read_per_mtok: 0.5, cache_write_per_mtok: 5}\n";

fn map(yaml: &str) -> PriceMap {
    serde_yaml::from_str(yaml).expect("a price map")
}

fn prices(yaml: &str) -> Prices {
    Prices::from_maps(&[&map(yaml)]).expect("valid prices")
}

#[test]
fn an_exact_override_wins_for_every_id_of_its_model_with_default_cache_rates() {
    let r = prices(OVERRIDES).rates(Some("anthropic.claude-haiku-4-5-20251001-v1:0"), 0);
    assert_eq!(
        r,
        Rates {
            input: 2.0,
            output: 8.0,
            cache_read: 0.2,
            cache_write: 2.5,
            cache_write_1h: 4.0,
            source: PriceSource::Override,
        }
    );
}

#[rstest]
#[case::the_longer_prefix("my-big-model", 3.0)]
#[case::matched_ignoring_case("MY-BIG-model", 3.0)]
#[case::the_shorter_prefix("my-small", 1.0)]
fn the_longest_matching_prefix_prices_a_model(#[case] model: &str, #[case] input: f64) {
    let r = prices(OVERRIDES).rates(Some(model), 0);
    assert_eq!((r.input, r.source), (input, PriceSource::Override));
}

#[test]
fn explicit_cache_rates_win_and_one_hour_writes_cost_1_6_times_five_minute_ones() {
    let r = prices(OVERRIDES).rates(Some("my-big-model"), 0);
    assert_eq!(
        (r.cache_read, r.cache_write, r.cache_write_1h),
        (0.5, 5.0, 8.0)
    );
}

#[test]
fn a_model_without_an_override_keeps_its_builtin_price() {
    let r = prices(OVERRIDES).rates(Some("gpt-4o"), 0);
    assert_eq!(
        r,
        Rates {
            input: 2.5,
            output: 10.0,
            cache_read: 0.25,
            cache_write: 3.125,
            cache_write_1h: 5.0,
            source: PriceSource::Builtin,
        }
    );
    assert_eq!((r.input, r.output), price_for(Some("gpt-4o"), 0));
}

#[test]
fn a_builtin_long_context_rate_applies_to_a_large_prompt() {
    let r = prices(OVERRIDES).rates(Some("gemini-2.5-pro"), 200_001);
    assert_eq!(
        (r.input, r.output, r.source),
        (2.5, 15.0, PriceSource::Builtin)
    );
}

#[rstest]
#[case::an_unknown_model(Some("nobody-knows"))]
#[case::no_model(None)]
fn a_model_without_any_price_is_charged_the_highest_known_rate(#[case] model: Option<&str>) {
    let r = prices(OVERRIDES).rates(model, 0);
    assert_eq!(r.source, PriceSource::Fallback);
    assert_eq!((r.input, r.output), fallback_price());
    assert_eq!(r.cache_read, r.input * 0.1);
}

#[rstest]
#[case::an_exact_override("x: {input_per_mtok: 1000, output_per_mtok: 2000}")]
#[case::a_prefix_override("\"x-*\": {input_per_mtok: 1000, output_per_mtok: 2000}")]
fn an_override_above_every_builtin_rate_raises_the_fallback(#[case] yaml: &str) {
    let r = prices(yaml).rates(Some("unknown"), 0);
    assert_eq!(
        (r.input, r.output, r.source),
        (1000.0, 2000.0, PriceSource::Fallback)
    );
}

#[test]
fn an_override_below_the_builtin_rates_leaves_the_fallback() {
    let r = prices("x: {input_per_mtok: 0, output_per_mtok: 0}").rates(Some("unknown"), 0);
    assert_eq!((r.input, r.output), fallback_price());
}

#[rstest]
#[case::builtin(
    "{}",
    "claude-sonnet-4-5",
    PriceSource::Builtin,
    (1000.0 * 3.0 + 200.0 * 3.75 + 100.0 * 6.0 + 2000.0 * 0.3 + 500.0 * 15.0) / 1e6
)]
#[case::an_override(
    "m: {input_per_mtok: 1, output_per_mtok: 2, cache_read_per_mtok: 0.5, cache_write_per_mtok: 10}",
    "m",
    PriceSource::Override,
    (1000.0 * 1.0 + 200.0 * 10.0 + 100.0 * 16.0 + 2000.0 * 0.5 + 500.0 * 2.0) / 1e6
)]
fn a_cost_charges_each_kind_of_token_at_its_rate(
    #[case] yaml: &str,
    #[case] model: &str,
    #[case] source: PriceSource,
    #[case] expected: f64,
) {
    let counts = TokenCounts {
        input: 1000,
        output: 500,
        cache_creation: 300,
        cache_creation_1h: 100,
        cache_read: 2000,
    };
    let (cost, priced_from) = prices(yaml).cost(&counts, Some(model));
    assert_eq!(priced_from, source);
    assert!((cost - expected).abs() < 1e-12, "{cost} {expected}");
}

#[test]
fn one_hour_writes_reported_above_all_writes_are_charged_as_all_writes() {
    let counts = TokenCounts {
        cache_creation: 100,
        cache_creation_1h: 300,
        ..TokenCounts::default()
    };
    let (cost, _) = prices("m: {input_per_mtok: 1, output_per_mtok: 1, cache_write_per_mtok: 10}")
        .cost(&counts, Some("m"));
    assert!((cost - 100.0 * 16.0 / 1e6).abs() < 1e-12, "{cost}");
}

#[test]
fn the_cost_of_a_large_prompt_is_at_the_long_context_rates() {
    let counts = TokenCounts {
        input: 150_000,
        cache_read: 50_001,
        output: 1_000,
        ..TokenCounts::default()
    };
    let (cost, _) = Prices::builtin().cost(&counts, Some("gemini-2.5-pro"));
    let expected = (150_000.0 * 2.5 + 50_001.0 * 0.25 + 1_000.0 * 15.0) / 1e6;
    assert!((cost - expected).abs() < 1e-12, "{cost} {expected}");
}

#[rstest]
#[case::a_negative_rate(
    "m: {input_per_mtok: -1, output_per_mtok: 1}",
    "input_per_mtok must be finite and not negative"
)]
#[case::a_nan_rate(
    "m: {input_per_mtok: 1, output_per_mtok: .nan}",
    "output_per_mtok must be finite"
)]
#[case::an_infinite_cache_read_rate(
    "m: {input_per_mtok: 1, output_per_mtok: 1, cache_read_per_mtok: .inf}",
    "cache_read_per_mtok must be finite"
)]
#[case::a_negative_cache_write_rate(
    "m: {input_per_mtok: 1, output_per_mtok: 1, cache_write_per_mtok: -0.5}",
    "cache_write_per_mtok must be finite and not negative"
)]
#[case::a_bare_wildcard("\"*\": {input_per_mtok: 1, output_per_mtok: 1}", "must be a model id")]
#[case::a_blank_id("\" \": {input_per_mtok: 1, output_per_mtok: 1}", "must be a model id")]
#[case::a_wildcard_inside(
    "\"a*b\": {input_per_mtok: 1, output_per_mtok: 1}",
    "must be a model id"
)]
#[case::surrounding_space(
    "\" m\": {input_per_mtok: 1, output_per_mtok: 1}",
    "must be a model id"
)]
#[case::space_before_the_wildcard(
    "\"m *\": {input_per_mtok: 1, output_per_mtok: 1}",
    "must be a model id"
)]
fn an_unusable_id_or_rate_is_refused(#[case] yaml: &str, #[case] needle: &str) {
    let err = validate_prices(&map(yaml))
        .expect_err("refused")
        .to_string();
    assert!(err.contains(needle), "{yaml}: {err}");
    assert!(Prices::from_maps(&[&map(yaml)]).is_err());
}

#[test]
fn zero_rates_and_prefixes_are_valid() {
    validate_prices(&map(
        "free: {input_per_mtok: 0, output_per_mtok: 0, cache_read_per_mtok: 0, cache_write_per_mtok: 0}\n\
         \"gpt-*\": {input_per_mtok: 1, output_per_mtok: 1}\n",
    ))
    .expect("valid");
}

#[test]
fn an_unknown_price_field_is_refused() {
    let err = serde_yaml::from_str::<PriceMap>("m: {input_per_mtok: 1, output: 1}")
        .expect_err("refused")
        .to_string();
    assert!(err.contains("output"), "{err}");
}

#[test]
fn a_later_map_replaces_an_earlier_maps_entry_for_the_same_model() {
    let first = map(
        "m: {input_per_mtok: 1, output_per_mtok: 1}\n\"p-*\": {input_per_mtok: 1, output_per_mtok: 1}\nn: {input_per_mtok: 7, output_per_mtok: 7}",
    );
    let second = map(
        "m: {input_per_mtok: 9, output_per_mtok: 9}\n\"p-*\": {input_per_mtok: 8, output_per_mtok: 8}",
    );
    let prices = Prices::from_maps(&[&first, &second]).expect("valid prices");
    assert_eq!(prices.rates(Some("m"), 0).input, 9.0);
    assert_eq!(prices.rates(Some("p-x"), 0).input, 8.0);
    assert_eq!(prices.rates(Some("n"), 0).input, 7.0);
}

#[test]
fn the_same_maps_always_build_the_same_prices() {
    let yaml = "\"aa-*\": {input_per_mtok: 1, output_per_mtok: 1}\n\
                \"bb-*\": {input_per_mtok: 2, output_per_mtok: 2}\n\
                \"cc-*\": {input_per_mtok: 3, output_per_mtok: 3}\n\
                \"dd-*\": {input_per_mtok: 4, output_per_mtok: 4}\n";
    let expected = prices(yaml);
    for _ in 0..16 {
        assert_eq!(prices(yaml), expected);
    }
}

#[rstest]
#[case::none("{}", true)]
#[case::an_exact_override("m: {input_per_mtok: 1, output_per_mtok: 1}", false)]
#[case::a_prefix_override("\"m*\": {input_per_mtok: 1, output_per_mtok: 1}", false)]
fn prices_are_empty_only_without_any_override(#[case] yaml: &str, #[case] is_empty: bool) {
    assert_eq!(prices(yaml).is_empty(), is_empty);
}

#[test]
fn the_builtin_prices_have_no_override() {
    assert!(Prices::builtin().is_empty());
}

#[rstest]
#[case::a_missing_file(None)]
#[case::an_empty_file(Some(" \n"))]
fn a_missing_or_empty_prices_file_has_no_overrides(#[case] contents: Option<&str>) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let file = dir.path().join("prices.yaml");
    if let Some(contents) = contents {
        std::fs::write(&file, contents).expect("write the prices file");
    }
    assert!(
        Prices::load(&file, &PriceMap::new())
            .expect("loaded")
            .is_empty()
    );
}

#[test]
fn the_config_prices_win_over_the_file() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let file = dir.path().join("prices.yaml");
    std::fs::write(
        &file,
        "m: {input_per_mtok: 1, output_per_mtok: 1}\nn: {input_per_mtok: 7, output_per_mtok: 7}\n",
    )
    .expect("write the prices file");
    let prices =
        Prices::load(&file, &map("m: {input_per_mtok: 9, output_per_mtok: 9}")).expect("loaded");
    assert_eq!(prices.rates(Some("m"), 0).input, 9.0);
    assert_eq!(prices.rates(Some("n"), 0).input, 7.0);
}

#[rstest]
#[case::not_a_price_map("m: {input_per_mtok: x}", "prices.yaml")]
#[case::an_invalid_rate(
    "m: {input_per_mtok: -1, output_per_mtok: 1}",
    "prices.yaml: prices: m"
)]
fn a_prices_file_that_is_not_valid_is_refused_naming_the_file(
    #[case] contents: &str,
    #[case] needle: &str,
) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let file = dir.path().join("prices.yaml");
    std::fs::write(&file, contents).expect("write the prices file");
    let err = Prices::load(&file, &PriceMap::new())
        .expect_err("refused")
        .to_string();
    assert!(err.contains(needle), "{err}");
}

#[test]
fn a_prices_file_that_cannot_be_read_is_refused_naming_the_file() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let err = Prices::load(dir.path(), &PriceMap::new())
        .expect_err("a directory is not a prices file")
        .to_string();
    assert!(err.starts_with("cannot read "), "{err}");
    assert!(err.contains(&dir.path().display().to_string()), "{err}");
}

#[rstest]
#[case(PriceSource::Builtin, "builtin")]
#[case(PriceSource::Override, "override")]
#[case(PriceSource::Fallback, "fallback")]
fn a_price_source_is_recorded_by_its_name(#[case] source: PriceSource, #[case] name: &str) {
    assert_eq!(source.as_str(), name);
}
