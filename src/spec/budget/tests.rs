use super::*;
use rstest::rstest;

fn budget(yaml: &str) -> anyhow::Result<Budget> {
    let budget: Budget = serde_yaml::from_str(yaml)?;
    budget.validate()?;
    Ok(budget)
}

#[rstest]
#[case::nan_cost("max_cost_usd: .nan", "max_cost_usd must be positive and finite")]
#[case::infinite_cost("max_cost_usd: .inf", "max_cost_usd must be positive and finite")]
#[case::negative_infinite_cost("max_cost_usd: -.inf", "max_cost_usd must be positive and finite")]
#[case::zero_cost("max_cost_usd: 0", "max_cost_usd must be positive and finite")]
#[case::negative_cost("max_cost_usd: -1", "max_cost_usd must be positive and finite")]
#[case::zero_tokens("max_tokens: 0", "max_tokens must be greater than 0")]
#[case::zero_duration("max_duration_secs: 0", "max_duration_secs must be greater than 0")]
#[case::zero_tool_calls("max_tool_calls: 0", "max_tool_calls must be greater than 0")]
#[case::zero_concurrency(
    "max_concurrent_requests: 0",
    "max_concurrent_requests must be greater than 0"
)]
#[case::zero_request_rate("requests_per_minute: 0", "requests_per_minute must be greater than 0")]
#[case::zero_token_rate("tokens_per_minute: 0", "tokens_per_minute must be greater than 0")]
#[case::period_without_limits("period: day", "period applies to max_tokens and max_cost_usd")]
#[case::period_with_only_tool_calls(
    "period: day\nmax_tool_calls: 3",
    "period applies to max_tokens and max_cost_usd"
)]
#[case::unknown_period("period: week\nmax_tokens: 1", "unknown variant `week`")]
#[case::unknown_key("max_token: 5", "unknown field `max_token`")]
fn unusable_limits_are_refused(#[case] yaml: &str, #[case] message: &str) {
    let err = budget(yaml).unwrap_err().to_string();
    assert!(err.contains(message), "{yaml}: {err}");
}

#[test]
fn the_smallest_usable_limits_are_accepted() {
    budget("max_cost_usd: 0.01\nmax_tokens: 1\nmax_duration_secs: 1\nmax_tool_calls: 1").unwrap();
    let b =
        budget("max_cost_usd: 5\nperiod: month\nrequests_per_minute: 60\ntokens_per_minute: 1000")
            .unwrap();
    assert_eq!(b.period, Some(BudgetPeriod::Month));
    assert_eq!(b.requests_per_minute, Some(60));
}

#[rstest]
#[case::default_concurrency("max_tool_calls: 3", DEFAULT_MAX_CONCURRENT_REQUESTS, false)]
#[case::set_concurrency("max_cost_usd: 1\nmax_concurrent_requests: 2", 2, true)]
#[case::tokens_limit_spend("max_tokens: 1", DEFAULT_MAX_CONCURRENT_REQUESTS, true)]
fn concurrency_and_spend_limits(
    #[case] yaml: &str,
    #[case] concurrency: u32,
    #[case] limits_spend: bool,
) {
    let b = budget(yaml).unwrap();
    assert_eq!(b.concurrency_limit(), concurrency);
    assert_eq!(b.limits_spend(), limits_spend);
}

#[rstest]
#[case(BudgetPeriod::Day, "day:2015-08-30")]
#[case(BudgetPeriod::Month, "month:2015-08")]
fn a_period_key_names_its_utc_calendar_period(#[case] period: BudgetPeriod, #[case] key: &str) {
    assert_eq!(period.key_at(1_440_938_160), key);
}

#[test]
fn the_current_period_key_is_todays() {
    let now = crate::state::clock::now_secs();
    assert_eq!(
        BudgetPeriod::Day.current_key(),
        BudgetPeriod::Day.key_at(now)
    );
}

#[rstest]
#[case::only_the_action("{}", "on_exceed=stop")]
#[case::every_limit(
    "max_tokens: 9\nmax_cost_usd: 5\nmax_duration_secs: 60\nmax_tool_calls: 3\n\
     max_concurrent_requests: 2\nrequests_per_minute: 60\ntokens_per_minute: 9\n\
     period: month\non_exceed: warn",
    "max_tokens=9, max_cost_usd=5, max_duration_secs=60, max_tool_calls=3, \
     max_concurrent_requests=2, requests_per_minute=60, tokens_per_minute=9, period=month, \
     on_exceed=warn"
)]
fn the_summary_lists_every_limit_that_is_set(#[case] yaml: &str, #[case] summary: &str) {
    assert_eq!(budget(yaml).unwrap().summary(), summary);
}

#[test]
fn remaining_displays_each_limit() {
    let b =
        budget("max_tokens: 5000\nmax_cost_usd: 1.0\nmax_tool_calls: 10\nmax_duration_secs: 60")
            .unwrap();
    assert_eq!(
        b.remaining(1000, 0.25, 4, Some(20)).to_string(),
        "4000tok $0.75 6tc 40s"
    );
    assert_eq!(
        b.remaining(9999, 5.0, 99, None).to_string(),
        "0tok $0.00 0tc"
    );
    assert_eq!(
        budget("{}")
            .unwrap()
            .remaining(1, 1.0, 1, Some(1))
            .to_string(),
        "unlimited"
    );
}
