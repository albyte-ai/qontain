use super::*;

fn budget(yaml: &str) -> anyhow::Result<Budget> {
    let budget: Budget = serde_yaml::from_str(yaml)?;
    budget.validate()?;
    Ok(budget)
}

#[test]
fn non_finite_and_non_positive_limits_are_rejected() {
    for yaml in [
        "max_cost_usd: .nan",
        "max_cost_usd: .inf",
        "max_cost_usd: -.inf",
        "max_cost_usd: 0",
        "max_cost_usd: -1",
        "max_tokens: 0",
        "max_duration_secs: 0",
        "max_tool_calls: 0",
        "max_concurrent_requests: 0",
    ] {
        assert!(budget(yaml).is_err(), "{yaml} accepted");
    }
    budget("max_cost_usd: 0.01\nmax_tokens: 1\nmax_duration_secs: 1\nmax_tool_calls: 1").unwrap();
}

#[test]
fn concurrency_defaults_and_spend_limits() {
    let b = budget("max_tool_calls: 3").unwrap();
    assert_eq!(b.concurrency_limit(), DEFAULT_MAX_CONCURRENT_REQUESTS);
    assert!(!b.limits_spend());
    let b = budget("max_cost_usd: 1\nmax_concurrent_requests: 2").unwrap();
    assert_eq!(b.concurrency_limit(), 2);
    assert!(b.limits_spend());
    assert!(budget("max_tokens: 1").unwrap().limits_spend());
}

#[test]
fn rate_limits_and_periods_are_validated() {
    for yaml in [
        "requests_per_minute: 0",
        "tokens_per_minute: 0",
        "period: day",
        "period: day\nmax_tool_calls: 3",
        "period: week\nmax_tokens: 1",
    ] {
        assert!(budget(yaml).is_err(), "{yaml} accepted");
    }
    let b =
        budget("max_cost_usd: 5\nperiod: month\nrequests_per_minute: 60\ntokens_per_minute: 1000")
            .unwrap();
    assert_eq!(b.period, Some(BudgetPeriod::Month));
    assert_eq!(b.requests_per_minute, Some(60));
    assert_eq!(BudgetPeriod::Day.key_at(1_440_938_160), "day:2015-08-30");
    assert_eq!(BudgetPeriod::Month.key_at(1_440_938_160), "month:2015-08");
}

#[test]
fn unknown_budget_keys_are_rejected() {
    let err = budget("max_token: 5").unwrap_err().to_string();
    assert!(err.contains("max_token"), "{err}");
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
