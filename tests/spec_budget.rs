use qontain::spec::{Budget, BudgetAction, BudgetViolation, UsageTracker};

fn make_budget(tokens: Option<u64>, cost: Option<f64>, tool_calls: Option<u64>) -> Budget {
    Budget {
        max_tokens: tokens,
        max_cost_usd: cost,
        max_duration_secs: None,
        max_tool_calls: tool_calls,
        max_concurrent_requests: None,
        on_exceed: BudgetAction::Stop,
        ..Default::default()
    }
}

#[test]
fn no_violation_when_under_budget() {
    let budget = make_budget(Some(1000), Some(1.0), Some(50));
    let tracker = UsageTracker {
        tokens_used: 500,
        cost_usd: 0.5,
        tool_calls: 25,
        started_at: None,
    };
    assert!(tracker.check_budget(&budget).is_none());
}

#[test]
fn detect_token_budget_exceeded() {
    let budget = make_budget(Some(1000), None, None);
    let tracker = UsageTracker {
        tokens_used: 1000,
        cost_usd: 0.0,
        tool_calls: 0,
        started_at: None,
    };
    let violation = tracker.check_budget(&budget).unwrap();
    assert_eq!(
        violation,
        BudgetViolation::TokensExceeded {
            used: 1000,
            limit: 1000
        }
    );
}

#[test]
fn detect_token_budget_exceeded_over_limit() {
    let budget = make_budget(Some(1000), None, None);
    let tracker = UsageTracker {
        tokens_used: 1500,
        cost_usd: 0.0,
        tool_calls: 0,
        started_at: None,
    };
    let violation = tracker.check_budget(&budget).unwrap();
    assert_eq!(
        violation,
        BudgetViolation::TokensExceeded {
            used: 1500,
            limit: 1000
        }
    );
}

#[test]
fn detect_cost_budget_exceeded() {
    let budget = make_budget(None, Some(1.0), None);
    let tracker = UsageTracker {
        tokens_used: 0,
        cost_usd: 1.0,
        tool_calls: 0,
        started_at: None,
    };
    let violation = tracker.check_budget(&budget).unwrap();
    match violation {
        BudgetViolation::CostExceeded { used, limit } => {
            assert!((used - 1.0).abs() < f64::EPSILON);
            assert!((limit - 1.0).abs() < f64::EPSILON);
        }
        _ => panic!("Expected CostExceeded"),
    }
}

#[test]
fn detect_tool_calls_exceeded() {
    let budget = make_budget(None, None, Some(100));
    let tracker = UsageTracker {
        tokens_used: 0,
        cost_usd: 0.0,
        tool_calls: 100,
        started_at: None,
    };
    let violation = tracker.check_budget(&budget).unwrap();
    assert_eq!(
        violation,
        BudgetViolation::ToolCallsExceeded {
            used: 100,
            limit: 100
        }
    );
}

#[test]
fn no_violation_with_no_limits() {
    let budget = Budget {
        max_tokens: None,
        max_cost_usd: None,
        max_duration_secs: None,
        max_tool_calls: None,
        max_concurrent_requests: None,
        on_exceed: BudgetAction::Stop,
        ..Default::default()
    };
    let tracker = UsageTracker {
        tokens_used: 999_999,
        cost_usd: 999.99,
        tool_calls: 999_999,
        started_at: None,
    };
    assert!(tracker.check_budget(&budget).is_none());
}

#[test]
fn token_priority_over_cost_when_both_exceeded() {
    let budget = make_budget(Some(100), Some(0.50), None);
    let tracker = UsageTracker {
        tokens_used: 200,
        cost_usd: 1.0,
        tool_calls: 0,
        started_at: None,
    };
    let violation = tracker.check_budget(&budget).unwrap();
    // Tokens are checked first
    assert!(matches!(violation, BudgetViolation::TokensExceeded { .. }));
}

#[test]
fn record_tokens_accumulates() {
    let mut tracker = UsageTracker::default();
    tracker.record_tokens(100, 50);
    tracker.record_tokens(200, 100);
    assert_eq!(tracker.tokens_used, 450);
}

#[test]
fn record_cost_accumulates() {
    let mut tracker = UsageTracker::default();
    tracker.record_cost(0.25);
    tracker.record_cost(0.30);
    assert!((tracker.cost_usd - 0.55).abs() < f64::EPSILON);
}

#[test]
fn record_tool_calls_accumulates() {
    let mut tracker = UsageTracker::default();
    tracker.record_tool_call();
    tracker.record_tool_call();
    tracker.record_tool_call();
    assert_eq!(tracker.tool_calls, 3);
}

#[test]
fn budget_violation_display() {
    let v = BudgetViolation::TokensExceeded {
        used: 1500,
        limit: 1000,
    };
    assert_eq!(v.to_string(), "Token budget exceeded: 1500/1000");

    let v = BudgetViolation::CostExceeded {
        used: 1.5,
        limit: 1.0,
    };
    assert_eq!(v.to_string(), "Cost budget exceeded: $1.5000/$1.0000");

    let v = BudgetViolation::ToolCallsExceeded {
        used: 150,
        limit: 100,
    };
    assert_eq!(v.to_string(), "Tool call budget exceeded: 150/100");

    let v = BudgetViolation::DurationExceeded {
        elapsed_secs: 7200,
        limit: 3600,
    };
    assert_eq!(v.to_string(), "Duration exceeded: 7200s/3600s");
}

#[test]
fn just_under_budget_no_violation() {
    let budget = make_budget(Some(1000), Some(1.0), Some(50));
    let tracker = UsageTracker {
        tokens_used: 999,
        cost_usd: 0.999,
        tool_calls: 49,
        started_at: None,
    };
    assert!(tracker.check_budget(&budget).is_none());
}

#[test]
fn detect_duration_exceeded() {
    let budget = Budget {
        max_tokens: None,
        max_cost_usd: None,
        max_duration_secs: Some(10),
        max_tool_calls: None,
        max_concurrent_requests: None,
        on_exceed: BudgetAction::Stop,
        ..Default::default()
    };
    // Set started_at to far in the past so elapsed > 10 seconds
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 100;
    let tracker = UsageTracker {
        tokens_used: 0,
        cost_usd: 0.0,
        tool_calls: 0,
        started_at: Some(started),
    };
    let violation = tracker.check_budget(&budget).unwrap();
    match violation {
        BudgetViolation::DurationExceeded {
            elapsed_secs,
            limit,
        } => {
            assert!(elapsed_secs >= 100);
            assert_eq!(limit, 10);
        }
        _ => panic!("Expected DurationExceeded, got {:?}", violation),
    }
}

#[test]
fn no_duration_violation_when_within_limit() {
    let budget = Budget {
        max_tokens: None,
        max_cost_usd: None,
        max_duration_secs: Some(9999),
        max_tool_calls: None,
        max_concurrent_requests: None,
        on_exceed: BudgetAction::Stop,
        ..Default::default()
    };
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let tracker = UsageTracker {
        tokens_used: 0,
        cost_usd: 0.0,
        tool_calls: 0,
        started_at: Some(started),
    };
    assert!(tracker.check_budget(&budget).is_none());
}

#[test]
fn no_duration_check_when_started_at_is_none() {
    let budget = Budget {
        max_tokens: None,
        max_cost_usd: None,
        max_duration_secs: Some(1),
        max_tool_calls: None,
        max_concurrent_requests: None,
        on_exceed: BudgetAction::Stop,
        ..Default::default()
    };
    let tracker = UsageTracker {
        tokens_used: 0,
        cost_usd: 0.0,
        tool_calls: 0,
        started_at: None,
    };
    // Should not trigger because started_at is None
    assert!(tracker.check_budget(&budget).is_none());
}

#[test]
fn cost_exactly_at_limit_triggers_violation() {
    let budget = make_budget(None, Some(1.0), None);
    let tracker = UsageTracker {
        tokens_used: 0,
        cost_usd: 1.0,
        tool_calls: 0,
        started_at: None,
    };
    assert!(tracker.check_budget(&budget).is_some());
}

#[test]
fn cost_just_under_limit_no_violation() {
    let budget = make_budget(None, Some(1.0), None);
    let tracker = UsageTracker {
        tokens_used: 0,
        cost_usd: 0.9999999999,
        tool_calls: 0,
        started_at: None,
    };
    assert!(tracker.check_budget(&budget).is_none());
}
