use super::*;

fn estimate(generation: bool) -> Estimate {
    Estimate {
        input_tokens: 10,
        output_tokens: 90,
        cost: 0.5,
        generation,
        model: None,
        price_source: PriceSource::Fallback,
    }
}

#[test]
fn head_and_tail_stay_bounded() {
    let mut tap = Tap::new(false);
    let chunk = vec![b'x'; 100 * 1024];
    for _ in 0..5 {
        tap.push(&chunk);
    }
    assert_eq!(tap.total(), 500 * 1024);
    assert_eq!(tap.head().len(), MAX_RECORDED_BODY);
    assert_eq!(tap.tail.len(), METER_TAIL);
    assert!(tap.truncated());
}

#[test]
fn unmetered_generations_are_charged_their_estimate() {
    let mut tap = Tap::new(false);
    tap.push(b"{\"no\":\"usage\"}");
    let charge = tap.charge(&estimate(true), true, Prices::builtin());
    assert_eq!(charge.metering, Metering::Failed);
    assert_eq!(charge.usage.total_tokens(), 100);
    assert_eq!(charge.usage.cost_usd, 0.5);

    assert_eq!(
        tap.charge(&estimate(false), true, Prices::builtin())
            .metering,
        Metering::NotLlm
    );
    assert_eq!(
        tap.charge(&estimate(true), false, Prices::builtin())
            .metering,
        Metering::NotLlm
    );
}
