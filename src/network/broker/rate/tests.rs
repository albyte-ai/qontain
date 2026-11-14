use super::*;

fn budget(rpm: Option<u32>, tpm: Option<u64>) -> Budget {
    Budget {
        requests_per_minute: rpm,
        tokens_per_minute: tpm,
        ..Default::default()
    }
}

#[test]
fn a_burst_over_the_request_rate_waits_for_the_refill() {
    let limits = RateLimits::default();
    let b = budget(Some(3), None);
    let t0 = Instant::now();
    for _ in 0..3 {
        limits.admit_at("a", &b, 0, t0).unwrap();
    }
    let refused = limits.admit_at("a", &b, 0, t0).unwrap_err();
    assert_eq!(refused.what, "requests_per_minute");
    assert_eq!(refused.retry_after_secs, 20, "one request every 20 s");
    assert!(limits.admit_at("b", &b, 0, t0).is_ok(), "per agent");
    assert!(
        limits
            .admit_at("a", &b, 0, t0 + Duration::from_secs(19))
            .is_err()
    );
    assert!(
        limits
            .admit_at("a", &b, 0, t0 + Duration::from_secs(20))
            .is_ok()
    );
}

#[test]
fn tokens_are_taken_on_the_estimate_refunded_and_may_go_into_debt() {
    let limits = RateLimits::default();
    let b = budget(Some(100), Some(6000));
    let t0 = Instant::now();
    limits.admit_at("a", &b, 4000, t0).unwrap();
    let refused = limits.admit_at("a", &b, 4000, t0).unwrap_err();
    assert_eq!(refused.what, "tokens_per_minute");
    assert_eq!(refused.retry_after_secs, 20);
    limits.refund_tokens("a", 3000);
    limits.admit_at("a", &b, 4000, t0).unwrap();

    let big = RateLimits::default();
    big.admit_at("a", &b, 10_000, t0).unwrap();
    let refused = big.admit_at("a", &b, 1, t0).unwrap_err();
    assert_eq!(
        refused.retry_after_secs, 41,
        "4000 tokens of debt plus one, at 100 a second"
    );
}

#[test]
fn a_refusal_takes_nothing_and_no_limit_admits_everything() {
    let limits = RateLimits::default();
    let b = budget(Some(1), Some(10));
    let t0 = Instant::now();
    assert!(limits.admit_at("a", &b, 20, t0).is_ok());
    assert_eq!(
        limits.admit_at("a", &b, 1, t0).unwrap_err().what,
        "tokens_per_minute"
    );
    let unlimited = budget(None, None);
    for _ in 0..1000 {
        limits.admit_at("a", &unlimited, u64::MAX, t0).unwrap();
    }
}

#[test]
fn a_zero_limit_refuses_every_request_for_a_whole_period() {
    let limits = RateLimits::default();
    let t0 = Instant::now();
    for b in [budget(Some(0), None), budget(None, Some(0))] {
        for later in [Duration::ZERO, Duration::from_secs(3600)] {
            let refused = limits.admit_at("a", &b, 1, t0 + later).unwrap_err();
            assert_eq!(refused.retry_after_secs, BUCKET_PERIOD.as_secs());
        }
    }
}
