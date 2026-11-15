use super::*;
use rstest::rstest;

const HAIKU: &str = "claude-haiku-4-5";
/// Builtin prices per million tokens.
const HAIKU_PRICES: (f64, f64) = (1.0, 5.0);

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

fn haiku_cost(input: u64, output: u64) -> f64 {
    (input as f64 * HAIKU_PRICES.0 + output as f64 * HAIKU_PRICES.1) / 1e6
}

fn tapped(chunks: &[&[u8]], event_stream: bool) -> Tap {
    let mut tap = Tap::new(event_stream);
    for chunk in chunks {
        tap.push(chunk);
    }
    tap
}

#[test]
fn a_small_body_is_kept_whole() {
    let tap = tapped(&[b"ab", b"c"], false);
    assert_eq!(tap.total(), 3);
    assert_eq!(tap.head(), b"abc");
    assert_eq!(tap.tail, b"abc");
    assert!(!tap.truncated());
}

#[test]
fn a_body_of_exactly_the_recorded_size_is_not_truncated() {
    let body = vec![b'x'; MAX_RECORDED_BODY];
    let mut tap = tapped(&[&body], false);
    assert!(!tap.truncated());
    tap.push(b"y");
    assert!(tap.truncated());
    assert_eq!(tap.head().len(), MAX_RECORDED_BODY);
    assert_eq!(tap.total(), MAX_RECORDED_BODY as u64 + 1);
}

#[test]
fn head_and_tail_stay_bounded() {
    let chunk = vec![b'x'; 100 * 1024];
    let tap = tapped(&[&chunk, &chunk, &chunk, &chunk, &chunk], false);
    assert_eq!(tap.total(), 500 * 1024);
    assert_eq!(tap.head().len(), MAX_RECORDED_BODY);
    assert_eq!(tap.tail.len(), METER_TAIL);
    assert!(tap.truncated());
}

#[test]
fn the_head_keeps_the_first_bytes_and_the_tail_the_last() {
    let mut first = vec![b'a'; MAX_RECORDED_BODY - 1];
    first.push(b'b');
    let mut last = vec![b'c'; METER_TAIL + 10];
    last.push(b'd');
    let mut tap = tapped(&[&first, b"between", &last], false);
    assert_eq!(tap.head(), first.as_slice());
    let tail = tap.tail.make_contiguous();
    assert_eq!(tail.len(), METER_TAIL);
    assert_eq!(tail.last(), Some(&b'd'));
    assert!(tail[..METER_TAIL - 1].iter().all(|b| *b == b'c'));
}

#[test]
fn the_tail_drops_its_oldest_bytes_first() {
    let mut tap = tapped(&[&vec![b'a'; METER_TAIL - 1], b"bcd"], false);
    let tail = tap.tail.make_contiguous();
    assert_eq!(tail.len(), METER_TAIL);
    assert_eq!(&tail[tail.len() - 3..], b"bcd");
    assert_eq!(tail[0], b'a');
    assert_eq!(tail.iter().filter(|b| **b == b'a').count(), METER_TAIL - 3);
}

#[test]
fn a_response_reporting_its_usage_is_charged_that_usage_at_its_models_price() {
    let mut tap = tapped(
        &[
            format!(r#"{{"model":"{HAIKU}","usage":{{"input_tokens":1000,"output_tokens":200}}}}"#)
                .as_bytes(),
        ],
        false,
    );
    let charge = tap.charge(&estimate(true), true, Prices::builtin());
    assert_eq!(charge.metering, Metering::Metered);
    assert_eq!(
        (charge.usage.prompt_tokens, charge.usage.completion_tokens),
        (1000, 200)
    );
    assert!((charge.usage.cost_usd - haiku_cost(1000, 200)).abs() < 1e-12);
    assert_eq!(charge.price_source, Some(PriceSource::Builtin));
}

#[test]
fn a_response_without_a_model_is_priced_at_the_requested_one() {
    let mut tap = tapped(
        &[br#"{"usage":{"input_tokens":1000,"output_tokens":200}}"#],
        false,
    );
    let requested = Estimate {
        model: Some(HAIKU.into()),
        ..estimate(true)
    };
    let charge = tap.charge(&requested, true, Prices::builtin());
    assert_eq!(charge.metering, Metering::Metered);
    assert_eq!(charge.usage.model.as_deref(), Some(HAIKU));
    assert!((charge.usage.cost_usd - haiku_cost(1000, 200)).abs() < 1e-12);
}

#[rstest]
#[case::at_the_very_end(0)]
#[case::followed_by_half_a_tail_of_events(32 * 1024)]
fn usage_near_the_end_of_a_long_stream_is_read_from_the_tail(#[case] trailing_bytes: usize) {
    const PING: &[u8] = b"event: ping\ndata: {\"type\":\"ping\"}\n\n";
    let start = format!(
        "event: message_start\ndata: {{\"type\":\"message_start\",\"message\":{{\"model\":\"{HAIKU}\",\"usage\":{{\"input_tokens\":1000,\"output_tokens\":1}}}}}}\n\n"
    );
    let pings = PING.repeat(MAX_RECORDED_BODY / PING.len() + 1);
    let end = "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":200}}\n\n";
    let trailing = PING.repeat(trailing_bytes / PING.len());
    let mut tap = tapped(&[start.as_bytes(), &pings, end.as_bytes(), &trailing], true);
    assert!(tap.truncated());
    let charge = tap.charge(&estimate(true), true, Prices::builtin());
    assert_eq!(charge.metering, Metering::Metered);
    assert_eq!(charge.usage.completion_tokens, 200);
}

#[test]
fn a_billable_generation_without_usage_is_charged_its_estimate() {
    let mut tap = tapped(&[b"{\"no\":\"usage\"}"], false);
    let charge = tap.charge(&estimate(true), true, Prices::builtin());
    assert_eq!(charge.metering, Metering::Failed);
    assert_eq!(
        (charge.usage.prompt_tokens, charge.usage.completion_tokens),
        (10, 90)
    );
    assert_eq!(charge.usage.total_tokens(), 100);
    assert_eq!(charge.usage.cost_usd, 0.5);
    assert_eq!(charge.price_source, Some(PriceSource::Fallback));
}

#[rstest]
#[case::not_a_generation(false, true)]
#[case::not_billable(true, false)]
#[case::neither(false, false)]
fn a_response_without_usage_that_is_not_billed_is_charged_nothing(
    #[case] generation: bool,
    #[case] billable: bool,
) {
    let mut tap = tapped(&[b"{\"no\":\"usage\"}"], false);
    let charge = tap.charge(&estimate(generation), billable, Prices::builtin());
    assert_eq!(charge.metering, Metering::NotLlm);
    assert_eq!(charge.usage, MeteredUsage::default());
    assert_eq!(charge.price_source, None);
}

#[rstest]
#[case(Metering::Metered, "metered")]
#[case(Metering::Failed, "failed")]
#[case(Metering::NotLlm, "not_llm")]
fn each_metering_outcome_has_a_recorded_name(#[case] metering: Metering, #[case] name: &str) {
    assert_eq!(metering.as_str(), name);
}
