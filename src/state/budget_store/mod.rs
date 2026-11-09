//! Budget admission behind a trait. By default a broker admits against its
//! own usage ledger ([`UsageStore`]), as it always has; another
//! implementation can admit against a budget shared with other brokers.
//! See docs/design/multi-node-budgets.md.

use super::usage::{ReservationId, UsageStore};
use crate::spec::Budget;
use anyhow::Result;
use std::time::Duration;

/// The outcome of reserving budget for one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reserve {
    /// Held until released or committed.
    Admitted(ReservationId),
    /// The budget (or this broker's lease of it) does not cover the request.
    Exhausted,
    /// The shared budget cannot be reached, and this broker's lease has
    /// expired: nothing may be admitted.
    Unavailable,
}

impl From<Option<ReservationId>> for Reserve {
    fn from(id: Option<ReservationId>) -> Self {
        id.map_or(Reserve::Exhausted, Reserve::Admitted)
    }
}

/// What admission reserves against and charges to.
#[async_trait::async_trait]
pub trait BudgetStore: Send + Sync {
    /// Reserve a request's estimate against the agent's token and cost
    /// ceilings, until [`Self::release_egress`].
    fn try_reserve_egress(
        &self,
        agent: &str,
        budget: &Budget,
        est_tokens: u64,
        est_cost: f64,
    ) -> Result<Reserve>;

    /// Hold an estimate without a check, for a request let through over
    /// budget (`on_exceed: warn`).
    fn force_reserve_egress(&self, agent: &str, est_tokens: u64, est_cost: f64) -> ReservationId;

    fn refresh_egress(&self, agent: &str, id: ReservationId) -> bool;

    fn release_egress(&self, agent: &str, id: ReservationId);

    /// A response's metered usage. The broker records it in its usage
    /// ledger separately, so the ledger itself does nothing here.
    fn charge_egress(&self, _agent: &str, _tokens: u64, _cost: f64) {}

    fn try_reserve_tool_call(&self, agent: &str, max_calls: Option<u64>) -> Result<Reserve>;

    fn commit_tool_call(&self, agent: &str, id: ReservationId);

    fn release_tool_call(&self, agent: &str, id: ReservationId);

    fn reservation_ttl(&self) -> Duration;

    /// After [`Reserve::Exhausted`]: wait up to `timeout` for more budget
    /// (a lease top-up). Whether any may have come, so a retry is worth it.
    async fn wait_for_budget(&self, _agent: &str, _timeout: Duration) -> bool {
        false
    }

    /// How long admission waits for a top-up before refusing.
    fn top_up_wait(&self) -> Duration {
        Duration::ZERO
    }
}

impl BudgetStore for UsageStore {
    fn try_reserve_egress(
        &self,
        agent: &str,
        budget: &Budget,
        est_tokens: u64,
        est_cost: f64,
    ) -> Result<Reserve> {
        Ok(self
            .try_reserve_egress_in(
                agent,
                budget.period,
                budget.max_tokens,
                budget.max_cost_usd,
                est_tokens,
                est_cost,
            )?
            .into())
    }

    fn force_reserve_egress(&self, agent: &str, est_tokens: u64, est_cost: f64) -> ReservationId {
        UsageStore::force_reserve_egress(self, agent, est_tokens, est_cost)
    }

    fn refresh_egress(&self, agent: &str, id: ReservationId) -> bool {
        UsageStore::refresh_egress(self, agent, id)
    }

    fn release_egress(&self, agent: &str, id: ReservationId) {
        UsageStore::release_egress(self, agent, id)
    }

    fn try_reserve_tool_call(&self, agent: &str, max_calls: Option<u64>) -> Result<Reserve> {
        Ok(UsageStore::try_reserve_tool_call(self, agent, max_calls)?.into())
    }

    fn commit_tool_call(&self, agent: &str, id: ReservationId) {
        UsageStore::commit_tool_call(self, agent, id)
    }

    fn release_tool_call(&self, agent: &str, id: ReservationId) {
        UsageStore::release_tool_call(self, agent, id)
    }

    fn reservation_ttl(&self) -> Duration {
        UsageStore::reservation_ttl(self)
    }
}

/// Reserve with `attempt`; while it finds the budget exhausted, wait for
/// top-ups and retry, for up to the store's [`BudgetStore::top_up_wait`].
pub async fn reserve_waiting(
    store: &dyn BudgetStore,
    agent: &str,
    mut attempt: impl FnMut() -> Result<Reserve>,
) -> Result<Reserve> {
    let deadline = tokio::time::Instant::now() + store.top_up_wait();
    loop {
        let reserved = attempt()?;
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if reserved != Reserve::Exhausted
            || left.is_zero()
            || !store.wait_for_budget(agent, left).await
        {
            return Ok(reserved);
        }
    }
}

#[cfg(test)]
mod tests;
