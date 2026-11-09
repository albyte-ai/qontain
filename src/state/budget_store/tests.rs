//! The admission contract every [`BudgetStore`] keeps, here for the usage
//! ledger.

use super::*;
use crate::spec::BudgetAction;

fn budget(tokens: Option<u64>, cost: Option<f64>, calls: Option<u64>) -> Budget {
    Budget {
        max_tokens: tokens,
        max_cost_usd: cost,
        max_tool_calls: calls,
        on_exceed: BudgetAction::Stop,
        ..Budget::default()
    }
}

async fn reserve(store: &dyn BudgetStore, budget: &Budget, tokens: u64, cost: f64) -> Reserve {
    reserve_waiting(store, "a", || {
        store.try_reserve_egress("a", budget, tokens, cost)
    })
    .await
    .unwrap()
}

async fn tool_call(store: &dyn BudgetStore) -> Reserve {
    reserve_waiting(store, "a", || store.try_reserve_tool_call("a", Some(2)))
        .await
        .unwrap()
}

/// What admission promises whatever the store: within the budget, a
/// request is admitted; past it, refused; a release or a metered charge
/// moves the line.
async fn admission_contract(name: &str, store: &dyn BudgetStore, local: &UsageStore) {
    let b = budget(Some(1000), Some(1.0), Some(2));
    let first = reserve(store, &b, 600, 0.01).await;
    let Reserve::Admitted(first) = first else {
        panic!("{name}: first request refused: {first:?}")
    };
    assert_eq!(
        reserve(store, &b, 600, 0.01).await,
        Reserve::Exhausted,
        "{name}: in-flight estimates count"
    );
    assert_eq!(
        reserve(store, &b, 1001, 0.0).await,
        Reserve::Exhausted,
        "{name}: an estimate past the budget"
    );
    store.release_egress("a", first);
    store.release_egress("a", first);
    let Reserve::Admitted(second) = reserve(store, &b, 600, 0.01).await else {
        panic!("{name}: a release frees the estimate")
    };
    store.release_egress("a", second);
    local.record("a", 500, 0, 0.01, 0, 0).unwrap();
    store.charge_egress("a", 500, 0.01);
    assert_eq!(
        reserve(store, &b, 600, 0.01).await,
        Reserve::Exhausted,
        "{name}: metered usage counts"
    );
    assert!(
        matches!(reserve(store, &b, 400, 0.01).await, Reserve::Admitted(_)),
        "{name}: what is left can still be spent"
    );

    let Reserve::Admitted(call) = tool_call(store).await else {
        panic!("{name}: first tool call refused")
    };
    store.release_tool_call("a", call);
    for _ in 0..2 {
        let Reserve::Admitted(call) = tool_call(store).await else {
            panic!("{name}: tool call within max refused")
        };
        store.commit_tool_call("a", call);
    }
    assert_eq!(
        tool_call(store).await,
        Reserve::Exhausted,
        "{name}: max_tool_calls"
    );
}

#[tokio::test]
async fn admission_contract_holds_for_the_ledger() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = UsageStore::with_path(dir.path().join("ledger.json")).unwrap();
    admission_contract("ledger", &ledger, &ledger).await;
    assert_eq!(ledger.top_up_wait(), Duration::ZERO);
    assert!(!ledger.wait_for_budget("a", Duration::from_secs(1)).await);
}
