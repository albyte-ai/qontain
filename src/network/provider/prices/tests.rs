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
    let expected = (1000.0 * 3.0 + 200.0 * 3.75 + 100.0 * 6.0 + 2000.0 * 0.3 + 500.0 * 15.0) / 1e6;
    assert!((cost - expected).abs() < 1e-12, "{cost} {expected}");
    let prices = Prices::from_maps(&[&map(
        "m: {input_per_mtok: 1, output_per_mtok: 2, cache_read_per_mtok: 0.5, cache_write_per_mtok: 10}",
    )])
    .unwrap();
    let (cost, source) = prices.cost(&counts, Some("m"));
    assert_eq!(source, PriceSource::Override);
    let expected = (1000.0 * 1.0 + 200.0 * 10.0 + 100.0 * 16.0 + 2000.0 * 0.5 + 500.0 * 2.0) / 1e6;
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
    let prices = Prices::load(&file, &map("m: {input_per_mtok: 9, output_per_mtok: 9}")).unwrap();
    assert_eq!(prices.rates(Some("m"), 0).input, 9.0);
    assert_eq!(prices.rates(Some("n"), 0).input, 7.0);
    std::fs::write(&file, "m: {input_per_mtok: x}").unwrap();
    let err = Prices::load(&file, &PriceMap::new())
        .unwrap_err()
        .to_string();
    assert!(err.contains("prices.yaml"), "{err}");
}
