//! Budget limits checked against an agent's usage.

use qontain::spec::{Budget, BudgetViolation, UsageTracker};
use rstest::rstest;

fn budget(tokens: Option<u64>, cost: Option<f64>, tool_calls: Option<u64>) -> Budget {
    Budget {
        max_tokens: tokens,
        max_cost_usd: cost,
        max_tool_calls: tool_calls,
        ..Default::default()
    }
}

fn used(tokens: u64, cost: f64, tool_calls: u64) -> UsageTracker {
    UsageTracker {
        tokens_used: tokens,
        cost_usd: cost,
        tool_calls,
        started_at: None,
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[rstest]
#[case::under_every_limit(budget(Some(1000), Some(1.0), Some(50)), used(999, 0.999, 49), None)]
#[case::no_limits(budget(None, None, None), used(999_999, 999.99, 999_999), None)]
#[case::tokens_at_the_limit(
    budget(Some(1000), None, None),
    used(1000, 0.0, 0),
    Some(BudgetViolation::TokensExceeded { used: 1000, limit: 1000 })
)]
#[case::tokens_over_the_limit(
    budget(Some(1000), None, None),
    used(1500, 0.0, 0),
    Some(BudgetViolation::TokensExceeded { used: 1500, limit: 1000 })
)]
#[case::cost_at_the_limit(
    budget(None, Some(1.0), None),
    used(0, 1.0, 0),
    Some(BudgetViolation::CostExceeded { used: 1.0, limit: 1.0 })
)]
#[case::cost_just_under_the_limit(budget(None, Some(1.0), None), used(0, 0.999_999, 0), None)]
#[case::tool_calls_at_the_limit(
    budget(None, None, Some(100)),
    used(0, 0.0, 100),
    Some(BudgetViolation::ToolCallsExceeded { used: 100, limit: 100 })
)]
#[case::tokens_are_reported_before_cost(
    budget(Some(100), Some(0.5), None),
    used(200, 1.0, 0),
    Some(BudgetViolation::TokensExceeded { used: 200, limit: 100 })
)]
#[case::cost_is_reported_before_tool_calls(
    budget(None, Some(0.5), Some(1)),
    used(0, 1.0, 5),
    Some(BudgetViolation::CostExceeded { used: 1.0, limit: 0.5 })
)]
fn usage_is_checked_against_each_limit_in_order(
    #[case] budget: Budget,
    #[case] usage: UsageTracker,
    #[case] expected: Option<BudgetViolation>,
) {
    assert_eq!(usage.check_budget(&budget), expected);
}

#[rstest]
#[case::past_the_limit(10, 100, true)]
#[case::at_the_limit(100, 100, true)]
#[case::within_the_limit(9999, 100, false)]
fn the_duration_limit_counts_from_the_start(
    #[case] limit: u64,
    #[case] ago: u64,
    #[case] exceeded: bool,
) {
    let budget = Budget {
        max_duration_secs: Some(limit),
        ..Default::default()
    };
    let usage = UsageTracker {
        started_at: Some(now_secs() - ago),
        ..Default::default()
    };
    match usage.check_budget(&budget) {
        Some(BudgetViolation::DurationExceeded {
            elapsed_secs,
            limit: reported,
        }) => {
            assert!(exceeded, "within {limit}s after {elapsed_secs}s");
            assert!((ago..ago + 5).contains(&elapsed_secs), "{elapsed_secs}");
            assert_eq!(reported, limit);
        }
        None => assert!(!exceeded),
        other => panic!("{other:?}"),
    }
}

#[test]
fn without_a_start_time_the_duration_limit_is_not_checked() {
    let budget = Budget {
        max_duration_secs: Some(1),
        ..Default::default()
    };
    assert_eq!(UsageTracker::default().check_budget(&budget), None);
}

#[test]
fn recorded_usage_accumulates_and_saturates() {
    let mut usage = UsageTracker::default();
    usage.record_tokens(100, 50);
    usage.record_tokens(200, 100);
    usage.record_cost(0.25);
    usage.record_cost(0.5);
    usage.record_tool_call();
    usage.record_tool_call();
    assert_eq!(usage.tokens_used, 450);
    assert_eq!(usage.cost_usd, 0.75);
    assert_eq!(usage.tool_calls, 2);

    usage.record_tokens(u64::MAX, 1);
    usage.tool_calls = u64::MAX;
    usage.record_tool_call();
    assert_eq!(usage.tokens_used, u64::MAX);
    assert_eq!(usage.tool_calls, u64::MAX);
}

#[rstest]
#[case(BudgetViolation::TokensExceeded { used: 1500, limit: 1000 }, "Token budget exceeded: 1500/1000")]
#[case(BudgetViolation::CostExceeded { used: 1.5, limit: 1.0 }, "Cost budget exceeded: $1.5000/$1.0000")]
#[case(BudgetViolation::ToolCallsExceeded { used: 150, limit: 100 }, "Tool call budget exceeded: 150/100")]
#[case(BudgetViolation::DurationExceeded { elapsed_secs: 7200, limit: 3600 }, "Duration budget exceeded: 7200s/3600s")]
fn a_violation_says_what_was_used_of_which_limit(
    #[case] violation: BudgetViolation,
    #[case] text: &str,
) {
    assert_eq!(violation.to_string(), text);
}
