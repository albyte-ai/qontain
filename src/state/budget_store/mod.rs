//! Budget admission behind a trait. By default a broker admits against its
//! own usage ledger ([`UsageStore`]), as it always has. Brokers that share a
//! budget admit against leases carved from it instead ([`LeasedBudgets`]),
//! taken from a [`LeaseBackend`]: an in-process one, or Redis with the
//! `budget-redis` feature. See docs/design/multi-node-budgets.md.

mod leased;
mod memory;
#[cfg(feature = "budget-redis")]
mod redis;

pub use leased::{LeaseOptions, LeasedBudgets, StoreLoss};
pub use memory::MemoryBackend;
#[cfg(feature = "budget-redis")]
pub use redis::RedisBackend;

use super::usage::{EgressLimits, ReservationId, UsageStore};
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
    /// The aggregate cost ceiling (or this broker's lease of it) does not
    /// cover the request: the circuit breaker trips.
    CeilingReached,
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
    /// ceilings (if it has a budget) and the aggregate cost ceiling (if
    /// any), until [`Self::release_egress`].
    fn try_reserve_egress(
        &self,
        agent: &str,
        budget: Option<&Budget>,
        est_tokens: u64,
        est_cost: f64,
    ) -> Result<Reserve>;

    /// Hold an estimate without the agent's budget check, for a request let
    /// through over budget (`on_exceed: warn`). The aggregate cost ceiling
    /// still applies.
    fn force_reserve_egress(&self, agent: &str, est_tokens: u64, est_cost: f64) -> Result<Reserve>;

    /// Whether egress is admitted against an aggregate cost ceiling, so
    /// every agent's requests are reserved, budgeted or not.
    fn has_ceiling(&self) -> bool {
        false
    }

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

    /// The circuit breaker was tripped or reset on this broker.
    fn breaker_set(&self, _tripped: bool) {}
}

impl BudgetStore for UsageStore {
    fn try_reserve_egress(
        &self,
        agent: &str,
        budget: Option<&Budget>,
        est_tokens: u64,
        est_cost: f64,
    ) -> Result<Reserve> {
        let limits = budget.map(|b| EgressLimits {
            period: b.period,
            max_tokens: b.max_tokens,
            max_cost: b.max_cost_usd,
        });
        self.reserve_egress(agent, limits, est_tokens, est_cost)
    }

    fn force_reserve_egress(&self, agent: &str, est_tokens: u64, est_cost: f64) -> Result<Reserve> {
        self.reserve_egress(agent, None, est_tokens, est_cost)
    }

    fn has_ceiling(&self) -> bool {
        self.has_cost_ceiling()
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

/// Reserve with `attempt`; while it finds the budget or the ceiling
/// exhausted, wait for top-ups and retry, for up to the store's
/// [`BudgetStore::top_up_wait`].
pub async fn reserve_waiting(
    store: &dyn BudgetStore,
    agent: &str,
    mut attempt: impl FnMut() -> Result<Reserve>,
) -> Result<Reserve> {
    let deadline = tokio::time::Instant::now() + store.top_up_wait();
    loop {
        let reserved = attempt()?;
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if !matches!(reserved, Reserve::Exhausted | Reserve::CeilingReached)
            || left.is_zero()
            || !store.wait_for_budget(agent, left).await
        {
            return Ok(reserved);
        }
    }
}

/// Tokens, cost and tool calls: usage, a lease, or what a lease lacks.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Amounts {
    pub tokens: u64,
    pub cost: f64,
    pub tool_calls: u64,
}

impl Amounts {
    fn add(&mut self, other: &Amounts) {
        self.tokens = self.tokens.saturating_add(other.tokens);
        self.cost = finite_sum(self.cost, other.cost);
        self.tool_calls = self.tool_calls.saturating_add(other.tool_calls);
    }

    fn sub(&mut self, other: &Amounts) {
        self.tokens = self.tokens.saturating_sub(other.tokens);
        self.cost = (self.cost - other.cost).max(0.0);
        self.tool_calls = self.tool_calls.saturating_sub(other.tool_calls);
    }

    fn max(&mut self, other: &Amounts) {
        self.tokens = self.tokens.max(other.tokens);
        self.cost = self.cost.max(other.cost);
        self.tool_calls = self.tool_calls.max(other.tool_calls);
    }
}

/// Costs only grow, and never become NaN or infinite.
pub(crate) fn finite_sum(a: f64, b: f64) -> f64 {
    let b = if b.is_nan() || b < 0.0 { 0.0 } else { b };
    (a + b).min(f64::MAX)
}

/// The ceilings a shared budget enforces; `None` is unlimited.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Limits {
    pub tokens: Option<u64>,
    pub cost: Option<f64>,
    pub tool_calls: Option<u64>,
}

impl Limits {
    /// The limits of `budget` that leases share.
    pub fn of(budget: &Budget) -> Self {
        Self {
            tokens: budget.max_tokens,
            cost: budget.max_cost_usd,
            tool_calls: budget.max_tool_calls,
        }
    }

    /// The limits as the store keeps them: one string per ceiling, empty
    /// when unlimited, so brokers compare them exactly.
    pub fn encode(&self) -> [String; 3] {
        [
            self.tokens.map(|v| v.to_string()).unwrap_or_default(),
            self.cost.map(|v| v.to_string()).unwrap_or_default(),
            self.tool_calls.map(|v| v.to_string()).unwrap_or_default(),
        ]
    }

    /// Limits as stored, one field per limit; an empty field is no limit.
    pub fn decode(fields: &[String; 3]) -> Self {
        Self {
            tokens: fields[0].parse().ok(),
            cost: fields[1].parse().ok(),
            tool_calls: fields[2].parse().ok(),
        }
    }

    /// Whether no limit is set.
    pub fn is_empty(&self) -> bool {
        *self == Limits::default()
    }
}

impl std::fmt::Display for Limits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let show = |v: Option<String>| v.unwrap_or_else(|| "unlimited".into());
        write!(
            f,
            "max_tokens={}, max_cost_usd={}, max_tool_calls={}",
            show(self.tokens.map(|v| v.to_string())),
            show(self.cost.map(|v| v.to_string())),
            show(self.tool_calls.map(|v| v.to_string())),
        )
    }
}

/// What registering a budget with the store found.
#[derive(Debug, Clone, PartialEq)]
pub enum Registration {
    /// First registration: the store took these limits.
    Created,
    /// The same run and limits were already there.
    Joined,
    /// A different run was there; its counters and leases are gone.
    Reset,
    /// Registered before with other limits.
    Mismatch(Limits),
}

/// One broker's report on one budget: usage metered since its last report,
/// and what its lease lacks for requests waiting on it.
#[derive(Debug, Clone)]
pub struct Report<'a> {
    pub broker: &'a str,
    pub run: &'a str,
    pub used: Amounts,
    /// The lease this broker needs at least (its reservations plus the
    /// waiting requests), granted up to what is left when the usual
    /// slice is smaller.
    pub want: Amounts,
    pub ttl: Duration,
    /// The most a lease may hold, as a fraction of each limit.
    pub slice: f64,
    /// Return the lease instead of renewing it.
    pub release: bool,
    /// The group's aggregate cost ceiling, for the fleet breaker.
    pub fleet_ceiling: Option<f64>,
    /// Add `used.cost` to the group's committed spend. False for the
    /// ceiling's own budget ([`FLEET_BUDGET`]), whose usage the agents'
    /// reports count already.
    pub fleet_spend: bool,
}

/// The store's answer to a report.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct LeaseState {
    /// This broker's lease after the report.
    pub lease: Amounts,
    /// Usage committed by every broker of the group.
    pub committed: Amounts,
    /// Brokers holding a live lease, this one included.
    pub brokers: u32,
    pub fleet: Fleet,
}

/// The group's circuit breaker and committed spend.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Fleet {
    pub tripped: bool,
    /// Bumped on every change of `tripped`, so a broker applies each change
    /// once and otherwise keeps its own state.
    pub generation: u64,
    pub committed_cost: f64,
}

/// A store brokers share budgets through. Every operation is one atomic
/// update.
#[async_trait::async_trait]
pub trait LeaseBackend: Send + Sync {
    /// Register `agent`'s budget in `group` for `run`. A different run
    /// resets the counters.
    async fn register(
        &self,
        group: &str,
        agent: &str,
        limits: &Limits,
        run: &str,
    ) -> Result<Registration>;

    /// Commit usage, renew and top up (or return) the broker's lease. None
    /// if the budget now belongs to another run.
    async fn report(
        &self,
        group: &str,
        agent: &str,
        report: &Report<'_>,
    ) -> Result<Option<LeaseState>>;

    /// Join the group's breaker for `run` (a new run resets it). Errors if
    /// it is registered with another ceiling.
    async fn register_fleet(&self, group: &str, ceiling: Option<f64>, run: &str) -> Result<Fleet>;

    /// Read the group's breaker, setting it first if `set` is given.
    async fn fleet(&self, group: &str, set: Option<bool>) -> Result<Fleet>;
}

/// The budget name of a group's aggregate cost ceiling, leased like an
/// agent's cost budget. Agent names start with a letter or digit, so it
/// never names an agent.
pub const FLEET_BUDGET: &str = "__fleet__";

/// The store key of one agent's budget in a group.
pub fn budget_key(group: &str, agent: &str) -> String {
    format!("qontain/{group}/{agent}")
}

/// Longest budget group name.
const MAX_GROUP_LEN: usize = 128;

/// A group name: what agent names allow, plus `.` and uppercase. Never `/`,
/// so groups cannot reach into each other's keys.
pub fn validate_group(group: &str) -> Result<()> {
    let valid = !group.is_empty()
        && group.len() <= MAX_GROUP_LEN
        && group
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !valid {
        anyhow::bail!(
            "budget_store group {group:?} must be 1-{MAX_GROUP_LEN} letters, digits, '-', '_' or '.'"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests;
