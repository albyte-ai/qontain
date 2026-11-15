use super::*;
use rstest::rstest;

const AGENT: &str = "a";
const REQUESTS: &str = "requests_per_minute";
const TOKENS: &str = "tokens_per_minute";

fn budget(rpm: Option<u32>, tpm: Option<u64>) -> Budget {
    Budget {
        requests_per_minute: rpm,
        tokens_per_minute: tpm,
        ..Default::default()
    }
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

#[test]
fn a_burst_over_the_request_rate_is_told_when_the_next_request_fits() {
    let limits = RateLimits::default();
    let b = budget(Some(3), None);
    let t0 = Instant::now();
    for _ in 0..3 {
        limits.admit_at(AGENT, &b, 0, t0).unwrap();
    }
    assert_eq!(
        limits.admit_at(AGENT, &b, 0, t0),
        Err(Limited {
            what: REQUESTS,
            retry_after_secs: 20,
        }),
        "one request every 20 s"
    );
    assert!(limits.admit_at(AGENT, &b, 0, t0 + secs(19)).is_err());
    assert!(limits.admit_at(AGENT, &b, 0, t0 + secs(20)).is_ok());
    assert!(
        limits.admit_at(AGENT, &b, 0, t0 + secs(20)).is_err(),
        "the refill was used up"
    );
}

#[test]
fn each_agent_has_its_own_buckets() {
    let limits = RateLimits::default();
    let b = budget(Some(1), None);
    let t0 = Instant::now();
    limits.admit_at(AGENT, &b, 0, t0).unwrap();
    assert!(limits.admit_at(AGENT, &b, 0, t0).is_err());
    assert!(limits.admit_at("b", &b, 0, t0).is_ok());
}

#[test]
fn a_bucket_never_refills_beyond_its_capacity() {
    let limits = RateLimits::default();
    let b = budget(Some(2), None);
    let t0 = Instant::now();
    let later = t0 + secs(3600);
    limits.admit_at(AGENT, &b, 0, t0).unwrap();
    limits.admit_at(AGENT, &b, 0, later).unwrap();
    limits.admit_at(AGENT, &b, 0, later).unwrap();
    assert!(limits.admit_at(AGENT, &b, 0, later).is_err());
}

#[test]
fn tokens_are_taken_on_the_estimate_and_refunds_make_room_again() {
    let limits = RateLimits::default();
    let b = budget(Some(100), Some(6000));
    let t0 = Instant::now();
    limits.admit_at(AGENT, &b, 4000, t0).unwrap();
    assert_eq!(
        limits.admit_at(AGENT, &b, 4000, t0),
        Err(Limited {
            what: TOKENS,
            retry_after_secs: 20,
        })
    );
    limits.refund_tokens(AGENT, 3000);
    limits.admit_at(AGENT, &b, 4000, t0).unwrap();
    assert!(limits.admit_at(AGENT, &b, 1001, t0).is_err());
}

#[test]
fn a_refund_never_fills_a_bucket_beyond_its_capacity() {
    let limits = RateLimits::default();
    let b = budget(None, Some(100));
    let t0 = Instant::now();
    limits.admit_at(AGENT, &b, 10, t0).unwrap();
    limits.refund_tokens(AGENT, 1_000_000);
    limits.admit_at(AGENT, &b, 100, t0).unwrap();
    assert!(limits.admit_at(AGENT, &b, 1, t0).is_err());
}

#[test]
fn a_zero_refund_changes_nothing() {
    let limits = RateLimits::default();
    let b = budget(None, Some(10));
    let t0 = Instant::now();
    limits.admit_at(AGENT, &b, 10, t0).unwrap();
    limits.refund_tokens(AGENT, 0);
    assert!(limits.admit_at(AGENT, &b, 1, t0).is_err());
}

#[test]
fn a_refund_for_an_agent_or_bucket_that_does_not_exist_changes_nothing() {
    let limits = RateLimits::default();
    limits.refund_tokens("nobody", 10);
    let b = budget(Some(1), None);
    let t0 = Instant::now();
    limits.admit_at(AGENT, &b, 0, t0).unwrap();
    limits.refund_tokens(AGENT, 10);
    assert!(limits.admit_at(AGENT, &b, 0, t0).is_err());
    assert!(limits.agents.lock().unwrap()[AGENT].tokens.is_none());
}

#[test]
fn a_request_larger_than_the_bucket_is_admitted_when_full_and_leaves_a_debt() {
    let limits = RateLimits::default();
    let b = budget(Some(100), Some(6000));
    let t0 = Instant::now();
    limits.admit_at(AGENT, &b, 10_000, t0).unwrap();
    assert_eq!(
        limits
            .admit_at(AGENT, &b, 1, t0)
            .unwrap_err()
            .retry_after_secs,
        41,
        "4000 tokens of debt plus one, at 100 a second"
    );
}

#[test]
fn a_request_larger_than_the_bucket_waits_until_the_bucket_is_full() {
    let limits = RateLimits::default();
    let b = budget(None, Some(6000));
    let t0 = Instant::now();
    limits.admit_at(AGENT, &b, 3000, t0).unwrap();
    assert_eq!(
        limits
            .admit_at(AGENT, &b, 10_000, t0)
            .unwrap_err()
            .retry_after_secs,
        30
    );
    assert!(limits.admit_at(AGENT, &b, 10_000, t0 + secs(30)).is_ok());
}

#[test]
fn a_refusal_takes_nothing_from_either_bucket() {
    let limits = RateLimits::default();
    let b = budget(Some(1), Some(10));
    let t0 = Instant::now();
    limits.admit_at(AGENT, &b, 20, t0).unwrap();
    assert_eq!(limits.admit_at(AGENT, &b, 1, t0).unwrap_err().what, TOKENS);
    let requests_only = budget(Some(1), None);
    assert!(
        limits
            .admit_at(AGENT, &requests_only, 0, t0 + secs(60))
            .is_ok(),
        "the refused request took no request slot"
    );
}

#[test]
fn the_longer_wait_names_what_ran_out() {
    let limits = RateLimits::default();
    let b = budget(Some(1), Some(60));
    let t0 = Instant::now();
    limits.admit_at(AGENT, &b, 59, t0).unwrap();
    assert_eq!(
        limits.admit_at(AGENT, &b, 1, t0),
        Err(Limited {
            what: REQUESTS,
            retry_after_secs: 60,
        })
    );
    let limits = RateLimits::default();
    limits.admit_at(AGENT, &b, 60, t0).unwrap();
    let b = budget(Some(2), Some(60));
    assert_eq!(
        limits.admit_at(AGENT, &b, 60, t0),
        Err(Limited {
            what: TOKENS,
            retry_after_secs: 60,
        })
    );
}

#[test]
fn a_short_wait_is_rounded_up_to_a_whole_second() {
    let limits = RateLimits::default();
    let b = budget(Some(600), None);
    let t0 = Instant::now();
    for _ in 0..600 {
        limits.admit_at(AGENT, &b, 0, t0).unwrap();
    }
    assert_eq!(
        limits
            .admit_at(AGENT, &b, 0, t0)
            .unwrap_err()
            .retry_after_secs,
        MIN_RETRY_AFTER_SECS
    );
}

#[test]
fn without_a_limit_every_request_is_admitted_and_nothing_is_tracked() {
    let limits = RateLimits::default();
    let t0 = Instant::now();
    let unlimited = budget(None, None);
    for _ in 0..1000 {
        limits.admit_at(AGENT, &unlimited, u64::MAX, t0).unwrap();
    }
    assert!(limits.agents.lock().unwrap().is_empty());
    assert!(limits.admit(AGENT, &unlimited, u64::MAX).is_ok());
}

#[test]
fn a_removed_limit_drops_its_bucket() {
    let limits = RateLimits::default();
    let t0 = Instant::now();
    limits
        .admit_at(AGENT, &budget(Some(1), Some(10)), 10, t0)
        .unwrap();
    limits
        .admit_at(AGENT, &budget(None, Some(10)), 0, t0)
        .unwrap();
    assert!(limits.agents.lock().unwrap()[AGENT].requests.is_none());
    assert!(
        limits
            .admit_at(AGENT, &budget(Some(1), None), 0, t0)
            .is_ok(),
        "a limit set again starts full"
    );
}

#[test]
fn a_lowered_limit_caps_what_is_left_at_the_new_capacity() {
    let limits = RateLimits::default();
    let t0 = Instant::now();
    limits
        .admit_at(AGENT, &budget(Some(10), None), 0, t0)
        .unwrap();
    let lowered = budget(Some(2), None);
    limits.admit_at(AGENT, &lowered, 0, t0).unwrap();
    limits.admit_at(AGENT, &lowered, 0, t0).unwrap();
    assert_eq!(
        limits.admit_at(AGENT, &lowered, 0, t0),
        Err(Limited {
            what: REQUESTS,
            retry_after_secs: 30,
        }),
        "the new rate refills one request every 30 s"
    );
}

#[test]
fn a_raised_limit_refills_at_the_new_rate_from_what_is_left() {
    let limits = RateLimits::default();
    let t0 = Instant::now();
    limits
        .admit_at(AGENT, &budget(Some(1), None), 0, t0)
        .unwrap();
    let raised = budget(Some(60), None);
    assert!(
        limits.admit_at(AGENT, &raised, 0, t0).is_err(),
        "raising a limit does not fill the bucket"
    );
    assert!(limits.admit_at(AGENT, &raised, 0, t0 + secs(1)).is_ok());
}

#[rstest]
#[case::requests(budget(Some(0), None))]
#[case::tokens(budget(None, Some(0)))]
fn a_zero_limit_refuses_every_request_for_a_whole_period(#[case] b: Budget) {
    let limits = RateLimits::default();
    let t0 = Instant::now();
    for later in [Duration::ZERO, secs(3600)] {
        let refused = limits.admit_at(AGENT, &b, 1, t0 + later).unwrap_err();
        assert_eq!(refused.retry_after_secs, BUCKET_PERIOD.as_secs());
    }
}
