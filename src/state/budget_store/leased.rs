//! Admission against leases on budgets a group of brokers shares.
//!
//! Each budgeted agent holds a lease: a slice of what is left of its
//! budget, granted by the store. Admission is the ledger's, in memory, with
//! the lease as the ceiling. A background task reports metered usage every
//! `report_every` (sooner when three quarters of a lease is used or a
//! request waits for more), which commits it, renews the lease and tops it
//! up in one atomic update. The same task keeps the broker's circuit
//! breaker in step with the group's.
//!
//! The group's aggregate cost ceiling is leased the same way, as the cost
//! budget [`FLEET_BUDGET`]: every egress estimate must fit the agent's lease
//! and the ceiling's.

use super::{
    Amounts, BudgetStore, FLEET_BUDGET, Fleet, LeaseBackend, Limits, Registration, Report, Reserve,
};
use crate::spec::Budget;
use crate::state::clock::now_ms;
use crate::state::usage::{
    RESERVATION_TTL_MS, ReservationId, UsageStore, is_live, next_reservation_id,
};
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// What a broker does once its lease has expired without the store.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StoreLoss {
    /// Refuse the agent's egress and tool calls (503).
    #[default]
    Refuse,
    /// Admit against the whole budget minus what the group had committed
    /// when the store was last reached. Gives up the shared bound.
    Local,
}

/// Timing and sizing of the leases a broker takes from the store.
#[derive(Debug, Clone)]
pub struct LeaseOptions {
    /// A lease not renewed for this long is the store's again.
    pub ttl: Duration,
    pub report_every: Duration,
    /// How long a request that does not fit its lease waits for a top-up.
    pub top_up_wait: Duration,
    /// Each store call's timeout.
    pub call_timeout: Duration,
    /// The most one lease holds, as a fraction of each limit.
    pub slice: f64,
    pub on_store_loss: StoreLoss,
}

const DEFAULT_LEASE_TTL: Duration = Duration::from_secs(30);
const DEFAULT_REPORT_INTERVAL: Duration = Duration::from_secs(1);
const DEFAULT_TOP_UP_WAIT: Duration = Duration::from_millis(250);
const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_LEASE_SLICE: f64 = 0.1;

/// The fraction of a lease spent or reserved past which it is topped up
/// before the next report is due.
const LOW_LEASE_FRACTION: f64 = 0.75;

impl Default for LeaseOptions {
    fn default() -> Self {
        Self {
            ttl: DEFAULT_LEASE_TTL,
            report_every: DEFAULT_REPORT_INTERVAL,
            top_up_wait: DEFAULT_TOP_UP_WAIT,
            call_timeout: DEFAULT_CALL_TIMEOUT,
            slice: DEFAULT_LEASE_SLICE,
            on_store_loss: StoreLoss::Refuse,
        }
    }
}

/// Budgets shared through a [`LeaseBackend`]. Build it with
/// [`LeasedBudgets::connect`], [`register`](Self::register) every agent,
/// then [`start`](Self::start) the reporting task.
pub struct LeasedBudgets {
    shared: Arc<Shared>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

struct Shared {
    backend: Arc<dyn LeaseBackend>,
    local: UsageStore,
    group: String,
    broker: String,
    run: String,
    options: LeaseOptions,
    fleet_ceiling: Option<f64>,
    breaker: Arc<AtomicBool>,
    state: Mutex<State>,
    wake: tokio::sync::Notify,
    stopping: AtomicBool,
    /// Counts finished report rounds, for requests waiting on a top-up.
    rounds: tokio::sync::watch::Sender<u64>,
}

#[derive(Default)]
struct State {
    agents: HashMap<String, AgentLease>,
    /// A local trip or reset not yet written to the store.
    breaker_pending: Option<bool>,
    fleet_generation: u64,
    store_down: bool,
}

#[derive(Default)]
struct AgentLease {
    limits: Limits,
    lease: Amounts,
    /// Metered since the last successful report.
    unreported: Amounts,
    /// What the group had committed at the last report.
    committed: Amounts,
    /// The lease is good until then: the last renewal's send time plus the
    /// TTL, never later than the store's own expiry.
    valid_until: Option<Instant>,
    egress: HashMap<u64, (Amounts, u64)>,
    tools: HashMap<u64, u64>,
    /// The largest request waiting for a top-up.
    waiting: Amounts,
    urgent: bool,
    /// The last report failed.
    failing: bool,
}

impl AgentLease {
    fn reserved(&mut self, now_ms: u64) -> Amounts {
        self.egress
            .retain(|_, (_, created)| is_live(*created, now_ms, RESERVATION_TTL_MS));
        self.tools
            .retain(|_, created| is_live(*created, now_ms, RESERVATION_TTL_MS));
        let mut held = Amounts {
            tool_calls: self.tools.len() as u64,
            ..Amounts::default()
        };
        for (amount, _) in self.egress.values() {
            held.add(amount);
        }
        held
    }

    /// What admission may still hand out, and whether against the whole
    /// budget (the store lost, `on_store_loss: local`); None if nothing:
    /// the lease expired and the broker refuses without the store.
    fn free(&mut self, now: Instant, loss: StoreLoss) -> Option<(Amounts, bool)> {
        let (mut free, whole) = match self.valid_until {
            Some(until) if now < until => (self.lease, false),
            Some(_) if loss == StoreLoss::Local => {
                let mut whole = Amounts {
                    tokens: self.limits.tokens.unwrap_or(0),
                    cost: self.limits.cost.unwrap_or(0.0),
                    tool_calls: self.limits.tool_calls.unwrap_or(0),
                };
                whole.sub(&self.committed);
                (whole, true)
            }
            _ => return None,
        };
        free.sub(&self.unreported);
        free.sub(&self.reserved(now_ms()));
        Some((free, whole))
    }

    fn fits(&self, free: &Amounts, need: &Amounts) -> bool {
        self.limits
            .tokens
            .is_none_or(|_| need.tokens <= free.tokens)
            && self.limits.cost.is_none_or(|_| need.cost <= free.cost)
            && self
                .limits
                .tool_calls
                .is_none_or(|_| need.tool_calls <= free.tool_calls)
    }

    /// More than [`LOW_LEASE_FRACTION`] of a limited lease is spent or
    /// reserved.
    fn running_low(&mut self) -> bool {
        let mut used = self.unreported;
        used.add(&self.reserved(now_ms()));
        let low =
            |limited: bool, used: f64, lease: f64| limited && used > lease * LOW_LEASE_FRACTION;
        low(
            self.limits.tokens.is_some(),
            used.tokens as f64,
            self.lease.tokens as f64,
        ) || low(self.limits.cost.is_some(), used.cost, self.lease.cost)
            || low(
                self.limits.tool_calls.is_some(),
                used.tool_calls as f64,
                self.lease.tool_calls as f64,
            )
    }
}

impl LeasedBudgets {
    /// Join `group`'s breaker on `backend` as broker `broker`. Fails if the
    /// store cannot be reached or holds another aggregate ceiling.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect(
        backend: Arc<dyn LeaseBackend>,
        local: UsageStore,
        group: &str,
        broker: &str,
        run: &str,
        options: LeaseOptions,
        fleet_ceiling: Option<f64>,
        breaker: Arc<AtomicBool>,
    ) -> Result<Self> {
        super::validate_group(group)?;
        let fleet = tokio::time::timeout(
            options.call_timeout,
            backend.register_fleet(group, fleet_ceiling, run),
        )
        .await
        .map_err(|_| anyhow::anyhow!("budget store timed out"))
        .and_then(|r| r)
        .with_context(|| format!("budget store: joining group {group}"))?;
        let shared = Arc::new(Shared {
            backend,
            local,
            group: group.to_string(),
            broker: broker.to_string(),
            run: run.to_string(),
            options,
            fleet_ceiling,
            breaker,
            state: Mutex::default(),
            wake: tokio::sync::Notify::new(),
            stopping: AtomicBool::new(false),
            rounds: tokio::sync::watch::Sender::new(0),
        });
        shared.apply_fleet(&fleet);
        if let Some(ceiling) = fleet_ceiling {
            let limits = Limits {
                cost: Some(ceiling),
                ..Limits::default()
            };
            shared.join(FLEET_BUDGET, limits).await?;
        }
        Ok(Self {
            shared,
            task: Mutex::new(None),
        })
    }

    /// Register an agent's budget with the group and take its first lease.
    /// Every agent is registered, budgeted or not, so the group's committed
    /// spend counts all of them.
    pub async fn register(&self, agent: &str, budget: Option<&Budget>) -> Result<()> {
        let limits = budget.map(Limits::of).unwrap_or_default();
        self.shared.join(agent, limits).await
    }

    /// Start reporting. Call once, inside a tokio runtime.
    pub fn start(&self) {
        let shared = self.shared.clone();
        let handle = tokio::spawn(async move { shared.run().await });
        *self.task.lock().unwrap_or_else(|p| p.into_inner()) = Some(handle);
    }

    /// Stop reporting, commit what is unreported and return every lease.
    pub async fn shutdown(&self) {
        self.shared.stopping.store(true, Ordering::SeqCst);
        self.shared.wake.notify_one();
        let task = self.task.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(task) = task {
            let _ = task.await;
        }
        let agents: Vec<String> = self.shared.lock().agents.keys().cloned().collect();
        for agent in agents {
            self.shared.report(&agent, true).await;
        }
    }

    /// For tests only: stop reporting and keep every lease, as a broker
    /// that died would.
    pub fn crash_for_tests(&self) {
        if let Some(task) = self.task.lock().unwrap_or_else(|p| p.into_inner()).take() {
            task.abort();
        }
        self.shared.lock().agents.clear();
    }

    /// The agent's lease and what the group had committed at the last
    /// report.
    pub fn lease(&self, agent: &str) -> Option<(Amounts, Amounts)> {
        let state = self.shared.lock();
        state.agents.get(agent).map(|a| (a.lease, a.committed))
    }
}

impl Drop for LeasedBudgets {
    fn drop(&mut self) {
        if let Some(task) = self.task.lock().unwrap_or_else(|p| p.into_inner()).take() {
            task.abort();
        }
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    async fn call<T>(&self, call: impl Future<Output = Result<T>>) -> Result<T> {
        tokio::time::timeout(self.options.call_timeout, call)
            .await
            .map_err(|_| anyhow::anyhow!("budget store timed out"))?
    }

    /// Register budget `name` with the group and take its first lease.
    async fn join(&self, name: &str, limits: Limits) -> Result<()> {
        let what = match name {
            FLEET_BUDGET => "max_total_cost_usd".to_string(),
            agent => format!("agent {agent}"),
        };
        let registered = self
            .call(self.backend.register(&self.group, name, &limits, &self.run))
            .await
            .with_context(|| format!("budget store: registering {what}"))?;
        match registered {
            Registration::Mismatch(stored) => anyhow::bail!(
                "{what}: group {} has budget {stored}, this broker {limits}; brokers sharing a \
                 group need the same budget (or a new budget_store.run)",
                self.group
            ),
            Registration::Reset => tracing::warn!(
                budget = %name, group = %self.group,
                "Budget belonged to another run; its counters were reset"
            ),
            Registration::Created | Registration::Joined => {}
        }
        self.lock().agents.insert(
            name.to_string(),
            AgentLease {
                limits,
                ..AgentLease::default()
            },
        );
        if !self.report(name, false).await {
            anyhow::bail!("budget store: no lease for {what}");
        }
        Ok(())
    }

    async fn run(self: Arc<Self>) {
        let mut tick = tokio::time::interval(self.options.report_every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let all = tokio::select! {
                _ = tick.tick() => true,
                _ = self.wake.notified() => false,
            };
            if self.stopping.load(Ordering::SeqCst) {
                return;
            }
            self.sync_fleet(all).await;
            let due: Vec<String> = {
                let mut state = self.lock();
                state
                    .agents
                    .iter_mut()
                    .filter(|(_, a)| all || a.urgent)
                    .map(|(name, a)| {
                        a.urgent = false;
                        name.clone()
                    })
                    .collect()
            };
            for agent in due {
                self.report(&agent, false).await;
            }
            self.rounds.send_modify(|n| *n = n.wrapping_add(1));
        }
    }

    /// Report one agent's usage. Whether the store answered.
    async fn report(&self, agent: &str, release: bool) -> bool {
        let (used, want, sent) = {
            let mut state = self.lock();
            let Some(a) = state.agents.get_mut(agent) else {
                return false;
            };
            let mut want = Amounts::default();
            if !release && a.waiting != Amounts::default() {
                want = a.reserved(now_ms());
                want.add(&a.waiting);
            }
            a.waiting = Amounts::default();
            (a.unreported, want, Instant::now())
        };
        let report = Report {
            broker: &self.broker,
            run: &self.run,
            used,
            want,
            ttl: self.options.ttl,
            slice: self.options.slice,
            release,
            fleet_ceiling: self.fleet_ceiling,
            fleet_spend: agent != FLEET_BUDGET,
        };
        let answer = self
            .call(self.backend.report(&self.group, agent, &report))
            .await;
        let mut state = self.lock();
        let was_down = state.store_down;
        let ok = matches!(answer, Ok(Some(_)));
        state.store_down = !ok;
        let fleet = {
            let Some(a) = state.agents.get_mut(agent) else {
                return false;
            };
            a.failing = !ok;
            match answer {
                Ok(Some(lease)) => {
                    a.lease = lease.lease;
                    a.unreported.sub(&used);
                    a.committed = lease.committed;
                    a.valid_until = (!release).then(|| sent + self.options.ttl);
                    Some(lease.fleet)
                }
                Ok(None) => {
                    tracing::error!(
                        %agent, group = %self.group,
                        "Another run reset this budget in the store; refusing the agent's egress"
                    );
                    a.lease = Amounts::default();
                    a.valid_until = None;
                    None
                }
                Err(e) => {
                    if !was_down {
                        tracing::error!(%agent, group = %self.group, error = %e, "Budget store unreachable; admitting on the current lease until it expires");
                    }
                    None
                }
            }
        };
        if ok && was_down {
            tracing::warn!(group = %self.group, "Budget store reachable again");
        }
        drop(state);
        if let Some(fleet) = fleet {
            self.apply_fleet(&fleet);
        }
        ok
    }

    async fn sync_fleet(&self, all: bool) {
        let pending = self.lock().breaker_pending.take();
        if !all && pending.is_none() {
            return;
        }
        match self.call(self.backend.fleet(&self.group, pending)).await {
            Ok(fleet) => self.apply_fleet(&fleet),
            Err(e) => {
                if let Some(tripped) = pending {
                    tracing::error!(group = %self.group, error = %e, "Could not share the breaker change; retrying");
                    self.lock().breaker_pending.get_or_insert(tripped);
                }
            }
        }
    }

    /// Take the group's breaker state when it changed since last seen.
    fn apply_fleet(&self, fleet: &Fleet) {
        let mut state = self.lock();
        if fleet.generation == state.fleet_generation {
            return;
        }
        state.fleet_generation = fleet.generation;
        if self.breaker.swap(fleet.tripped, Ordering::SeqCst) != fleet.tripped {
            if fleet.tripped {
                tracing::error!(group = %self.group, committed_cost_usd = fleet.committed_cost, "Fleet circuit breaker TRIPPED, all egress halted");
            } else {
                tracing::warn!(group = %self.group, "Fleet circuit breaker reset");
            }
        }
    }

    /// Reserve `need` against the agent's lease (unless `forced`, for
    /// `on_exceed: warn`) and, for egress, its cost against the lease of
    /// the group's cost ceiling.
    fn reserve(&self, agent: &str, need: Amounts, tool: bool, forced: bool) -> Reserve {
        let now = Instant::now();
        let loss = self.options.on_store_loss;
        let mut state = self.lock();
        if !forced {
            let Some(a) = state.agents.get_mut(agent) else {
                return Reserve::Unavailable;
            };
            let Some((free, whole)) = a.free(now, loss) else {
                return Reserve::Unavailable;
            };
            if !a.fits(&free, &need) {
                a.waiting.max(&need);
                return if a.failing && !whole {
                    Reserve::Unavailable
                } else {
                    Reserve::Exhausted
                };
            }
        }
        let cost = Amounts {
            cost: need.cost,
            ..Amounts::default()
        };
        let ceiling = !tool && self.fleet_ceiling.is_some();
        if ceiling {
            let Some(f) = state.agents.get_mut(FLEET_BUDGET) else {
                return Reserve::Unavailable;
            };
            let Some((free, whole)) = f.free(now, loss) else {
                return Reserve::Unavailable;
            };
            if !f.fits(&free, &cost) {
                f.waiting.max(&cost);
                return if f.failing && !whole {
                    Reserve::Unavailable
                } else {
                    Reserve::CeilingReached
                };
            }
        }
        let id = next_reservation_id();
        let mut low = Vec::new();
        if let Some(a) = state.agents.get_mut(agent) {
            if tool {
                a.tools.insert(id, now_ms());
            } else {
                a.egress.insert(id, (need, now_ms()));
            }
            if a.running_low() {
                low.push(agent);
            }
        }
        if ceiling && let Some(f) = state.agents.get_mut(FLEET_BUDGET) {
            f.egress.insert(id, (cost, now_ms()));
            if f.running_low() {
                low.push(FLEET_BUDGET);
            }
        }
        drop(state);
        for name in low {
            self.urge(name);
        }
        Reserve::Admitted(ReservationId(id))
    }

    /// Apply `change` to the agent's lease and the ceiling's, if there is
    /// one (`true` for the ceiling's).
    fn each_lease(&self, agent: &str, mut change: impl FnMut(&str, &mut AgentLease, bool)) {
        let mut state = self.lock();
        for (name, fleet) in [(agent, false), (FLEET_BUDGET, true)] {
            if let Some(lease) = state.agents.get_mut(name) {
                change(name, lease, fleet);
            }
        }
    }

    fn urge(&self, agent: &str) {
        if let Some(a) = self.lock().agents.get_mut(agent) {
            a.urgent = true;
        }
        self.wake.notify_one();
    }
}

fn egress_need(est_tokens: u64, est_cost: f64) -> Amounts {
    Amounts {
        tokens: est_tokens.max(1),
        cost: est_cost.max(0.0),
        tool_calls: 0,
    }
}

#[async_trait::async_trait]
impl BudgetStore for LeasedBudgets {
    fn try_reserve_egress(
        &self,
        agent: &str,
        _budget: Option<&Budget>,
        est_tokens: u64,
        est_cost: f64,
    ) -> Result<Reserve> {
        Ok(self
            .shared
            .reserve(agent, egress_need(est_tokens, est_cost), false, false))
    }

    fn force_reserve_egress(&self, agent: &str, est_tokens: u64, est_cost: f64) -> Result<Reserve> {
        Ok(self
            .shared
            .reserve(agent, egress_need(est_tokens, est_cost), false, true))
    }

    fn has_ceiling(&self) -> bool {
        self.shared.fleet_ceiling.is_some()
    }

    fn refresh_egress(&self, agent: &str, id: ReservationId) -> bool {
        let now = now_ms();
        let mut held = false;
        self.shared.each_lease(agent, |_, lease, fleet| {
            if let Some((_, created)) = lease.egress.get_mut(&id.0)
                && is_live(*created, now, RESERVATION_TTL_MS)
            {
                *created = now;
                held |= !fleet;
            }
        });
        held
    }

    fn release_egress(&self, agent: &str, id: ReservationId) {
        self.shared.each_lease(agent, |_, lease, _| {
            lease.egress.remove(&id.0);
        });
    }

    fn charge_egress(&self, agent: &str, tokens: u64, cost: f64) {
        let mut low = Vec::new();
        self.shared.each_lease(agent, |name, lease, fleet| {
            lease.unreported.add(&Amounts {
                tokens: if fleet { 0 } else { tokens },
                cost,
                tool_calls: 0,
            });
            if lease.running_low() {
                low.push(name.to_string());
            }
        });
        for name in low {
            self.shared.urge(&name);
        }
    }

    fn try_reserve_tool_call(&self, agent: &str, _max_calls: Option<u64>) -> Result<Reserve> {
        let need = Amounts {
            tool_calls: 1,
            ..Amounts::default()
        };
        Ok(self.shared.reserve(agent, need, true, false))
    }

    fn commit_tool_call(&self, agent: &str, id: ReservationId) {
        let low = match self.shared.lock().agents.get_mut(agent) {
            Some(a) => {
                a.tools.remove(&id.0);
                a.unreported.tool_calls = a.unreported.tool_calls.saturating_add(1);
                a.running_low()
            }
            None => false,
        };
        if let Err(e) = self.shared.local.record_tool_call(agent) {
            tracing::error!(%agent, error = %e, "Failed to record a tool call");
        }
        if low {
            self.shared.urge(agent);
        }
    }

    fn release_tool_call(&self, agent: &str, id: ReservationId) {
        if let Some(a) = self.shared.lock().agents.get_mut(agent) {
            a.tools.remove(&id.0);
        }
    }

    fn reservation_ttl(&self) -> Duration {
        Duration::from_millis(RESERVATION_TTL_MS)
    }

    async fn wait_for_budget(&self, agent: &str, timeout: Duration) -> bool {
        let mut rounds = self.shared.rounds.subscribe();
        rounds.borrow_and_update();
        self.shared.urge(agent);
        let fleet_waiting = self
            .shared
            .lock()
            .agents
            .get(FLEET_BUDGET)
            .is_some_and(|f| f.waiting != Amounts::default());
        if fleet_waiting {
            self.shared.urge(FLEET_BUDGET);
        }
        tokio::time::timeout(timeout, rounds.changed())
            .await
            .is_ok_and(|r| r.is_ok())
    }

    fn top_up_wait(&self) -> Duration {
        self.shared.options.top_up_wait
    }

    fn breaker_set(&self, tripped: bool) {
        self.shared.lock().breaker_pending = Some(tripped);
        self.shared.wake.notify_one();
    }
}

#[cfg(test)]
mod tests;
