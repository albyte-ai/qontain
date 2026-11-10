//! Per-agent usage (tokens, cost, requests, tool calls) and budget
//! reservations.
//!
//! The broker's admission checks run on every request, so they work on an
//! in-memory ledger: one per usage file per process, shared by every
//! `UsageStore` opened on that file. Changes are kept as per-agent deltas
//! and written to the file in the background, merged into whatever other
//! processes wrote, so readers elsewhere (`qontain top`, the dashboard, a
//! budget monitor) see a recent snapshot and concurrent writers in different
//! processes add up rather than overwrite each other.
//!
//! Reservations are process-local: an in-flight request belongs to the
//! broker serving it, and dies with it.

use super::budget_store::Reserve;
use super::store::JsonFileStore;
use crate::spec::BudgetPeriod;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

/// Per-agent accumulated usage, persisted to disk so every qontain process
/// (broker, monitor, inspect) sees the same numbers.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AgentUsage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cost_usd: f64,
    pub requests: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    #[serde(default)]
    pub tool_calls: u64,
}

impl AgentUsage {
    pub fn total_tokens(&self) -> u64 {
        self.prompt_tokens.saturating_add(self.completion_tokens)
    }

    /// Add `other`, saturating: a crafted usage report must never wrap a
    /// counter back below its budget.
    fn add(&mut self, other: &AgentUsage) {
        self.prompt_tokens = self.prompt_tokens.saturating_add(other.prompt_tokens);
        self.completion_tokens = self
            .completion_tokens
            .saturating_add(other.completion_tokens);
        self.cost_usd = add_cost(self.cost_usd, other.cost_usd);
        self.requests = self.requests.saturating_add(other.requests);
        self.bytes_in = self.bytes_in.saturating_add(other.bytes_in);
        self.bytes_out = self.bytes_out.saturating_add(other.bytes_out);
        self.tool_calls = self.tool_calls.saturating_add(other.tool_calls);
    }
}

/// Costs only grow, and never become NaN or infinite.
fn add_cost(a: f64, b: f64) -> f64 {
    let b = if b.is_nan() || b < 0.0 { 0.0 } else { b };
    (a + b).min(f64::MAX)
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct UsageFile {
    agents: HashMap<String, AgentUsage>,
    /// Usage per agent and calendar period (`agent@day:2026-11-08`), for
    /// budgets with a `period`. Kept across runs; only the current day's
    /// and month's are kept.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    periods: HashMap<String, AgentUsage>,
}

/// The ledger key of an agent's usage in a calendar period. Agent names
/// cannot contain `@`, so it never collides with an agent's own key.
fn period_key(agent: &str, period: BudgetPeriod) -> String {
    format!("{agent}@{}", period.current_key())
}

fn is_period_key(key: &str) -> bool {
    key.contains('@')
}

/// Whether a period key names the current day or month.
fn is_current_period(key: &str) -> bool {
    key.rsplit_once('@').is_some_and(|(_, period)| {
        period == BudgetPeriod::Day.current_key() || period == BudgetPeriod::Month.current_key()
    })
}

impl UsageFile {
    /// Run and period usage under their ledger keys.
    fn ledger_view(&self) -> HashMap<String, AgentUsage> {
        let mut all = self.agents.clone();
        all.extend(self.periods.iter().map(|(k, v)| (k.clone(), v.clone())));
        all
    }
}

/// Changes to one agent not yet written: optionally a reset, then additions.
#[derive(Debug, Clone, Default)]
struct Delta {
    reset: bool,
    add: AgentUsage,
}

impl Delta {
    fn apply(&self, usage: &mut AgentUsage) {
        if self.reset {
            *usage = AgentUsage::default();
        }
        usage.add(&self.add);
    }

    /// `self` followed by `later`.
    fn then(mut self, later: Delta) -> Delta {
        if later.reset {
            return later;
        }
        self.add.add(&later.add);
        self
    }
}

/// One in-flight egress reservation: the estimate of a request admitted but
/// not yet metered, counted against the budget so a concurrent burst cannot
/// all pass admission on the same pre-burst usage.
#[derive(Clone, Copy)]
struct Reservation {
    tokens: u64,
    cost: f64,
    /// When the reservation was made or last refreshed.
    created_ms: u64,
}

/// A reservation not refreshed for this long is presumed dead (hung request
/// or a meter task that never released) and stops counting against the
/// budget. The broker refreshes the reservation of a response it is still
/// relaying, so a long stream keeps its reservation.
pub(crate) const RESERVATION_TTL_MS: u64 = 10 * 60 * 1000;

/// Handle for one reservation; release or commit exactly that one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReservationId(pub(crate) u64);

/// An aggregate cost ceiling over some agents, checked at admission against
/// their recorded cost plus their live reservations. Both are running
/// totals: the recorded one is summed again after the ledger's base may
/// have changed under it, and both are before a request is refused.
struct Ceiling {
    agents: HashSet<String>,
    limit: f64,
    committed: f64,
    reserved: f64,
    stale: bool,
}

#[derive(Default)]
struct LedgerState {
    loaded: bool,
    /// Usage as last read from or written to the file.
    base: HashMap<String, AgentUsage>,
    /// Changes being written right now.
    inflight: HashMap<String, Delta>,
    /// Changes not yet written.
    pending: HashMap<String, Delta>,
    egress: HashMap<String, HashMap<u64, Reservation>>,
    tools: HashMap<String, HashMap<u64, u64>>,
    ceilings: HashMap<u64, Ceiling>,
}

impl LedgerState {
    fn view(&self, agent: &str) -> AgentUsage {
        let mut usage = self.base.get(agent).cloned().unwrap_or_default();
        for delta in [self.inflight.get(agent), self.pending.get(agent)]
            .into_iter()
            .flatten()
        {
            delta.apply(&mut usage);
        }
        usage
    }

    fn pending_mut(&mut self, agent: &str) -> &mut Delta {
        self.pending.entry(agent.to_string()).or_default()
    }

    /// Add `cost` (negative: subtract) to the recorded or the reserved
    /// total of every ceiling over `agent`.
    fn adjust_ceilings(&mut self, agent: &str, cost: f64, reserved: bool) {
        for c in self.ceilings.values_mut() {
            if !c.agents.contains(agent) {
                continue;
            }
            let total = if reserved {
                &mut c.reserved
            } else {
                &mut c.committed
            };
            *total = if cost < 0.0 {
                (*total + cost).max(0.0)
            } else {
                add_cost(*total, cost)
            };
        }
    }

    fn mark_ceilings_stale(&mut self) {
        for c in self.ceilings.values_mut() {
            c.stale = true;
        }
    }

    fn insert_reservation(&mut self, agent: &str, tokens: u64, cost: f64, now: u64) -> u64 {
        let id = next_reservation_id();
        let reservation = Reservation {
            tokens,
            cost,
            created_ms: now,
        };
        self.egress
            .entry(agent.to_string())
            .or_default()
            .insert(id, reservation);
        self.adjust_ceilings(agent, cost, true);
        id
    }

    fn remove_reservation(&mut self, agent: &str, id: u64) {
        let Some(bucket) = self.egress.get_mut(agent) else {
            return;
        };
        let removed = bucket.remove(&id);
        if bucket.is_empty() {
            self.egress.remove(agent);
        }
        if let Some(r) = removed {
            self.adjust_ceilings(agent, -r.cost, true);
        }
    }

    fn sweep_egress(&mut self, agent: &str, now: u64, ttl_ms: u64) {
        let Some(bucket) = self.egress.get_mut(agent) else {
            return;
        };
        let mut expired = 0.0;
        bucket.retain(|_, r| {
            let live = now.saturating_sub(r.created_ms) < ttl_ms;
            if !live {
                expired = add_cost(expired, r.cost);
            }
            live
        });
        if expired > 0.0 {
            self.adjust_ceilings(agent, -expired, true);
        }
    }

    fn recorded_cost(&self, agents: &HashSet<String>) -> f64 {
        agents
            .iter()
            .fold(0.0, |sum, a| add_cost(sum, self.view(a).cost_usd))
    }

    fn reserved_cost(&self, agents: &HashSet<String>) -> f64 {
        agents
            .iter()
            .filter_map(|a| self.egress.get(a))
            .flat_map(|bucket| bucket.values())
            .fold(0.0, |sum, r| add_cost(sum, r.cost))
    }

    /// Whether ceiling `id` has room for `agent` to spend `est_cost` more.
    /// Exact (every agent summed, expired reservations swept) whenever the
    /// running totals say no.
    fn ceiling_admits(
        &mut self,
        id: u64,
        agent: &str,
        est_cost: f64,
        now: u64,
        ttl_ms: u64,
    ) -> bool {
        let fits = |c: &Ceiling| add_cost(add_cost(c.committed, c.reserved), est_cost) <= c.limit;
        match self.ceilings.get(&id) {
            Some(c) if c.agents.contains(agent) => {
                if !c.stale && fits(c) {
                    return true;
                }
            }
            _ => return true,
        }
        let Some(mut c) = self.ceilings.remove(&id) else {
            return true;
        };
        c.committed = self.recorded_cost(&c.agents);
        c.stale = false;
        if !fits(&c) {
            for agent in &c.agents {
                self.sweep_egress(agent, now, ttl_ms);
            }
            c.reserved = self.reserved_cost(&c.agents);
        }
        let admitted = fits(&c);
        self.ceilings.insert(id, c);
        admitted
    }

    /// Usage recorded under `key` (the agent's, or one of its periods) plus
    /// the agent's live reservations, after sweeping expired ones.
    fn projected(&mut self, key: &str, agent: &str, now: u64, ttl_ms: u64) -> (u64, f64) {
        let recorded = self.view(key);
        self.sweep_egress(agent, now, ttl_ms);
        let bucket = self.egress.entry(agent.to_string()).or_default();
        let held_tokens = bucket
            .values()
            .fold(0u64, |sum, r| sum.saturating_add(r.tokens));
        let held_cost = bucket.values().fold(0.0, |sum, r| add_cost(sum, r.cost));
        (
            recorded.total_tokens().saturating_add(held_tokens),
            add_cost(recorded.cost_usd, held_cost),
        )
    }

    fn live_tool_reservations(&mut self, agent: &str, now: u64, ttl_ms: u64) -> u64 {
        let bucket = self.tools.entry(agent.to_string()).or_default();
        bucket.retain(|_, created| now.saturating_sub(*created) < ttl_ms);
        bucket.len() as u64
    }
}

struct Ledger {
    file: JsonFileStore<UsageFile>,
    state: Mutex<LedgerState>,
    /// Serializes this process's reads and writes of the file.
    io: Mutex<()>,
    flush_scheduled: AtomicBool,
}

impl Ledger {
    fn state(&self) -> MutexGuard<'_, LedgerState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn io(&self) -> MutexGuard<'_, ()> {
        self.io.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Re-read the file so changes from other processes become visible.
    fn refresh(&self) -> Result<()> {
        let _io = self.io();
        let loaded = self.file.load();
        let mut state = self.state();
        state.loaded = true;
        state.base = loaded?.ledger_view();
        state.mark_ceilings_stale();
        Ok(())
    }

    fn ensure_loaded(&self) -> Result<()> {
        if self.state().loaded {
            return Ok(());
        }
        self.refresh()
    }

    /// Write pending changes, merged into the file's current content.
    fn flush(&self) -> Result<()> {
        let _io = self.io();
        let batch = {
            let mut state = self.state();
            if state.pending.is_empty() {
                return Ok(());
            }
            let batch = std::mem::take(&mut state.pending);
            state.inflight = batch.clone();
            batch
        };
        let written = self.file.update(|file| {
            for (key, delta) in &batch {
                let map = if is_period_key(key) {
                    &mut file.periods
                } else {
                    &mut file.agents
                };
                let usage = map.entry(key.clone()).or_default();
                delta.apply(usage);
                if *usage == AgentUsage::default() {
                    map.remove(key);
                }
            }
            file.periods.retain(|key, _| is_current_period(key));
            file.ledger_view()
        });
        let mut state = self.state();
        let inflight = std::mem::take(&mut state.inflight);
        match written {
            Ok(agents) => {
                state.loaded = true;
                state.base = agents;
                state.mark_ceilings_stale();
                Ok(())
            }
            Err(e) => {
                for (agent, delta) in inflight {
                    let merged = match state.pending.remove(&agent) {
                        Some(later) => delta.then(later),
                        None => delta,
                    };
                    state.pending.insert(agent, merged);
                }
                Err(e)
            }
        }
    }

    fn schedule_flush(self: &Arc<Self>) {
        if self.flush_scheduled.swap(true, Ordering::AcqRel) {
            return;
        }
        let ledger = self.clone();
        let run = move || {
            ledger.flush_scheduled.store(false, Ordering::Release);
            if let Err(e) = ledger.flush() {
                tracing::error!(path = %ledger.file.path().display(), error = %e, "Failed to persist usage");
            }
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                runtime.spawn_blocking(run);
            }
            Err(_) => run(),
        }
    }
}

fn ledger_for(path: &Path) -> Result<Arc<Ledger>> {
    static LEDGERS: OnceLock<Mutex<HashMap<PathBuf, Arc<Ledger>>>> = OnceLock::new();
    let mut ledgers = LEDGERS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if let Some(ledger) = ledgers.get(path) {
        return Ok(ledger.clone());
    }
    let ledger = Arc::new(Ledger {
        file: JsonFileStore::new(path.to_path_buf())?,
        state: Mutex::default(),
        io: Mutex::default(),
        flush_scheduled: AtomicBool::new(false),
    });
    ledgers.insert(path.to_path_buf(), ledger.clone());
    Ok(ledger)
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn next_reservation_id() -> u64 {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    SEQ.fetch_add(1, Ordering::Relaxed)
}

/// Usage of every agent, stored at `~/.qontain/usage.json` by default.
pub struct UsageStore {
    ledger: Arc<Ledger>,
    reservation_ttl_ms: u64,
    /// This store's aggregate cost ceiling in the ledger, if it has one.
    ceiling: Option<u64>,
}

impl UsageStore {
    pub fn new() -> Result<Self> {
        Self::with_path(Self::default_path()?)
    }

    /// `~/.qontain/usage.json`.
    pub fn default_path() -> Result<PathBuf> {
        Ok(super::paths::qontain_dir()?.join("usage.json"))
    }

    pub fn with_path(path: PathBuf) -> Result<Self> {
        Ok(Self {
            ledger: ledger_for(&path)?,
            reservation_ttl_ms: RESERVATION_TTL_MS,
            ceiling: None,
        })
    }

    /// Admit every egress request reserved through this store against an
    /// aggregate cost ceiling over `agents` as well: their recorded cost,
    /// their live reservations and the request's estimate must stay within
    /// `limit`.
    pub fn with_cost_ceiling<S: Into<String>>(
        mut self,
        agents: impl IntoIterator<Item = S>,
        limit: f64,
    ) -> Self {
        self.set_cost_ceiling(agents, limit);
        self
    }

    /// See [`Self::with_cost_ceiling`]; replaces any earlier ceiling.
    pub fn set_cost_ceiling<S: Into<String>>(
        &mut self,
        agents: impl IntoIterator<Item = S>,
        limit: f64,
    ) {
        let id = next_reservation_id();
        let agents: HashSet<String> = agents.into_iter().map(Into::into).collect();
        let mut state = self.ledger.state();
        let reserved = state.reserved_cost(&agents);
        let ceiling = Ceiling {
            agents,
            limit,
            committed: 0.0,
            reserved,
            stale: true,
        };
        if let Some(old) = self.ceiling.replace(id) {
            state.ceilings.remove(&old);
        }
        state.ceilings.insert(id, ceiling);
    }

    pub fn has_cost_ceiling(&self) -> bool {
        self.ceiling.is_some()
    }

    /// How long an unrefreshed reservation lives (default 10 minutes).
    pub fn with_reservation_ttl(mut self, ttl: std::time::Duration) -> Self {
        self.reservation_ttl_ms = (ttl.as_millis() as u64).max(1);
        self
    }

    pub fn reservation_ttl(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.reservation_ttl_ms)
    }

    /// Load the file now, so later admission checks never wait on disk.
    pub fn preload(&self) -> Result<()> {
        self.ledger.ensure_loaded()
    }

    /// Write pending changes to the file now.
    pub fn flush(&self) -> Result<()> {
        self.ledger.flush()
    }

    pub fn record(
        &self,
        agent: &str,
        prompt_tokens: u64,
        completion_tokens: u64,
        cost_usd: f64,
        bytes_in: u64,
        bytes_out: u64,
    ) -> Result<()> {
        let mut state = self.ledger.state();
        state.pending_mut(agent).add.add(&AgentUsage {
            prompt_tokens,
            completion_tokens,
            cost_usd,
            requests: 1,
            bytes_in,
            bytes_out,
            tool_calls: 0,
        });
        state.adjust_ceilings(agent, cost_usd.max(0.0), false);
        drop(state);
        self.ledger.schedule_flush();
        Ok(())
    }

    /// Add one metered response to the agent's usage in the current
    /// `period`, which a new run does not reset.
    pub fn record_period(
        &self,
        agent: &str,
        period: BudgetPeriod,
        prompt_tokens: u64,
        completion_tokens: u64,
        cost_usd: f64,
    ) {
        self.ledger
            .state()
            .pending_mut(&period_key(agent, period))
            .add
            .add(&AgentUsage {
                prompt_tokens,
                completion_tokens,
                cost_usd,
                requests: 1,
                ..AgentUsage::default()
            });
        self.ledger.schedule_flush();
    }

    /// The agent's usage in the current `period`, including changes from
    /// other processes.
    pub fn get_period(&self, agent: &str, period: BudgetPeriod) -> Result<AgentUsage> {
        self.ledger.refresh()?;
        Ok(self.current_period(agent, period))
    }

    /// This process's view of the agent's usage in the current `period`.
    pub fn current_period(&self, agent: &str, period: BudgetPeriod) -> AgentUsage {
        self.ledger.state().view(&period_key(agent, period))
    }

    pub fn record_tool_call(&self, agent: &str) -> Result<()> {
        let mut state = self.ledger.state();
        let calls = &mut state.pending_mut(agent).add.tool_calls;
        *calls = calls.saturating_add(1);
        drop(state);
        self.ledger.schedule_flush();
        Ok(())
    }

    /// Reserve one tool call against `max_calls` (if set), counting recorded
    /// calls and calls still in flight. Pass the id to `commit_tool_call`
    /// once the call was dispatched, or `release_tool_call` if it never was.
    pub fn try_reserve_tool_call(
        &self,
        agent: &str,
        max_calls: Option<u64>,
    ) -> Result<Option<ReservationId>> {
        self.ledger.ensure_loaded()?;
        let now = now_ms();
        let mut state = self.ledger.state();
        let used = state
            .view(agent)
            .tool_calls
            .saturating_add(state.live_tool_reservations(agent, now, self.reservation_ttl_ms));
        if max_calls.is_some_and(|max| used >= max) {
            return Ok(None);
        }
        let id = next_reservation_id();
        state
            .tools
            .entry(agent.to_string())
            .or_default()
            .insert(id, now);
        Ok(Some(ReservationId(id)))
    }

    /// The reserved call happened: count it.
    pub fn commit_tool_call(&self, agent: &str, id: ReservationId) {
        let mut state = self.ledger.state();
        if let Some(bucket) = state.tools.get_mut(agent) {
            bucket.remove(&id.0);
        }
        let calls = &mut state.pending_mut(agent).add.tool_calls;
        *calls = calls.saturating_add(1);
        drop(state);
        self.ledger.schedule_flush();
    }

    /// The reserved call never reached a backend: free it without counting.
    pub fn release_tool_call(&self, agent: &str, id: ReservationId) {
        if let Some(bucket) = self.ledger.state().tools.get_mut(agent) {
            bucket.remove(&id.0);
        }
    }

    /// Recorded usage of `agent`, including changes from other processes.
    pub fn get(&self, agent: &str) -> Result<AgentUsage> {
        self.ledger.refresh()?;
        Ok(self.ledger.state().view(agent))
    }

    /// This process's view of `agent`, without touching the file.
    pub fn current(&self, agent: &str) -> AgentUsage {
        self.ledger.state().view(agent)
    }

    /// Admit an egress request against hard token/cost ceilings: the request
    /// is admitted only if recorded usage, live reservations and its own
    /// estimate together stay within each ceiling. On success the estimate
    /// stays reserved until `release_egress`.
    pub fn try_reserve_egress(
        &self,
        agent: &str,
        max_tokens: Option<u64>,
        max_cost: Option<f64>,
        est_tokens: u64,
        est_cost: f64,
    ) -> Result<Option<ReservationId>> {
        self.try_reserve_egress_in(agent, None, max_tokens, max_cost, est_tokens, est_cost)
    }

    /// [`Self::try_reserve_egress`] against the agent's usage in the current
    /// `period` when one is given, instead of its usage in this run.
    pub fn try_reserve_egress_in(
        &self,
        agent: &str,
        period: Option<BudgetPeriod>,
        max_tokens: Option<u64>,
        max_cost: Option<f64>,
        est_tokens: u64,
        est_cost: f64,
    ) -> Result<Option<ReservationId>> {
        let budget = EgressLimits {
            period,
            max_tokens,
            max_cost,
        };
        Ok(
            match self.reserve_egress(agent, Some(budget), est_tokens, est_cost)? {
                Reserve::Admitted(id) => Some(id),
                _ => None,
            },
        )
    }

    /// Reserve an egress estimate against the agent's `budget` (none: no
    /// check) and this store's cost ceiling, under one lock.
    pub(crate) fn reserve_egress(
        &self,
        agent: &str,
        budget: Option<EgressLimits>,
        est_tokens: u64,
        est_cost: f64,
    ) -> Result<Reserve> {
        self.ledger.ensure_loaded()?;
        let est_tokens = est_tokens.max(1);
        let now = now_ms();
        let ttl = self.reservation_ttl_ms;
        let mut state = self.ledger.state();
        if let Some(b) = budget {
            let key = b
                .period
                .map_or_else(|| agent.to_string(), |p| period_key(agent, p));
            let (tokens, cost) = state.projected(&key, agent, now, ttl);
            if b.max_tokens
                .is_some_and(|max| tokens.saturating_add(est_tokens) > max)
                || b.max_cost.is_some_and(|max| add_cost(cost, est_cost) > max)
            {
                return Ok(Reserve::Exhausted);
            }
        }
        if let Some(ceiling) = self.ceiling
            && !state.ceiling_admits(ceiling, agent, est_cost, now, ttl)
        {
            return Ok(Reserve::CeilingReached);
        }
        Ok(Reserve::Admitted(ReservationId(
            state.insert_reservation(agent, est_tokens, est_cost, now),
        )))
    }

    /// Hold an egress reservation without a budget check, for requests let
    /// through over budget (`on_exceed: warn`) so they are still counted.
    pub fn force_reserve_egress(
        &self,
        agent: &str,
        est_tokens: u64,
        est_cost: f64,
    ) -> ReservationId {
        let mut state = self.ledger.state();
        ReservationId(state.insert_reservation(agent, est_tokens.max(1), est_cost, now_ms()))
    }

    /// Release a specific reservation. Releasing twice, or releasing one that
    /// expired, does nothing.
    pub fn release_egress(&self, agent: &str, id: ReservationId) {
        self.ledger.state().remove_reservation(agent, id.0);
    }

    /// Keep a reservation alive: its request is still in progress. Returns
    /// whether it was still held (an expired or released one is not
    /// revived).
    pub fn refresh_egress(&self, agent: &str, id: ReservationId) -> bool {
        let now = now_ms();
        let ttl = self.reservation_ttl_ms;
        let mut state = self.ledger.state();
        match state.egress.get_mut(agent).and_then(|b| b.get_mut(&id.0)) {
            Some(r) if now.saturating_sub(r.created_ms) < ttl => {
                r.created_ms = now;
                true
            }
            _ => false,
        }
    }

    /// Number of live egress reservations held for an agent.
    pub fn reservation_count(&self, agent: &str) -> usize {
        self.ledger.state().egress.get(agent).map_or(0, |b| b.len())
    }

    #[cfg(test)]
    fn age_reservations_for_test(&self, agent: &str) {
        if let Some(bucket) = self.ledger.state().egress.get_mut(agent) {
            for r in bucket.values_mut() {
                r.created_ms = r.created_ms.saturating_sub(RESERVATION_TTL_MS + 1000);
            }
        }
    }

    /// Recorded usage of every agent.
    pub fn all(&self) -> Result<HashMap<String, AgentUsage>> {
        self.ledger.refresh()?;
        let state = self.ledger.state();
        let mut agents: Vec<&String> = state.base.keys().collect();
        agents.extend(state.inflight.keys());
        agents.extend(state.pending.keys());
        Ok(agents
            .into_iter()
            .filter(|a| !is_period_key(a))
            .map(|a| (a.clone(), state.view(a)))
            .filter(|(_, usage)| *usage != AgentUsage::default())
            .collect())
    }

    /// Forget an agent's usage, on disk before returning: a new run must not
    /// start from the previous run's spend. Its usage per calendar period
    /// is kept: a period budget spans runs.
    pub fn reset(&self, agent: &str) -> Result<()> {
        let mut state = self.ledger.state();
        *state.pending_mut(agent) = Delta {
            reset: true,
            add: AgentUsage::default(),
        };
        state.mark_ceilings_stale();
        drop(state);
        self.ledger.flush()
    }
}

/// An agent's spend limits, for [`UsageStore::reserve_egress`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct EgressLimits {
    pub period: Option<BudgetPeriod>,
    pub max_tokens: Option<u64>,
    pub max_cost: Option<f64>,
}

impl Drop for UsageStore {
    fn drop(&mut self) {
        if let Some(ceiling) = self.ceiling {
            self.ledger.state().ceilings.remove(&ceiling);
        }
        let pending = !self.ledger.state().pending.is_empty();
        if pending && let Err(e) = self.ledger.flush() {
            tracing::error!(path = %self.ledger.file.path().display(), error = %e, "Failed to persist usage");
        }
    }
}

#[cfg(test)]
mod reservation_tests {
    use super::*;

    fn store() -> (UsageStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let s = UsageStore::with_path(dir.path().join("u.json")).unwrap();
        (s, dir)
    }

    #[test]
    fn leaked_reservation_is_swept_after_ttl_freeing_budget() {
        let (s, _d) = store();
        let agent = "leaky";
        let first = s
            .try_reserve_egress(agent, Some(1000), None, 800, 0.0)
            .unwrap();
        assert!(first.is_some(), "first request admitted");
        assert!(
            s.try_reserve_egress(agent, Some(1000), None, 800, 0.0)
                .unwrap()
                .is_none(),
            "second request denied while first is in flight"
        );
        assert_eq!(s.reservation_count(agent), 1);

        s.age_reservations_for_test(agent);

        assert!(
            s.try_reserve_egress(agent, Some(1000), None, 800, 0.0)
                .unwrap()
                .is_some(),
            "stale reservation not swept, budget leaked"
        );
        assert_eq!(s.reservation_count(agent), 1);
    }

    #[test]
    fn a_refreshed_reservation_outlives_the_ttl() {
        let dir = tempfile::tempdir().unwrap();
        let s = UsageStore::with_path(dir.path().join("u.json"))
            .unwrap()
            .with_reservation_ttl(std::time::Duration::from_millis(200));
        assert_eq!(s.reservation_ttl(), std::time::Duration::from_millis(200));
        let id = s
            .try_reserve_egress("a", Some(1000), None, 800, 0.0)
            .unwrap()
            .unwrap();
        for _ in 0..4 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            assert!(s.refresh_egress("a", id));
        }
        assert!(
            s.try_reserve_egress("a", Some(1000), None, 800, 0.0)
                .unwrap()
                .is_none(),
            "a refreshed reservation must keep counting"
        );
        std::thread::sleep(std::time::Duration::from_millis(250));
        assert!(
            !s.refresh_egress("a", id),
            "an expired reservation is not revived"
        );
        s.release_egress("a", id);
        assert!(!s.refresh_egress("a", id));
        assert!(!s.refresh_egress("nobody", id));
    }

    #[test]
    fn a_request_whose_estimate_alone_exceeds_the_budget_is_denied() {
        let (s, _d) = store();
        assert!(
            s.try_reserve_egress("a", Some(1000), None, 1001, 0.0)
                .unwrap()
                .is_none()
        );
        assert!(
            s.try_reserve_egress("a", Some(1000), None, 1000, 0.0)
                .unwrap()
                .is_some()
        );
        assert!(
            s.try_reserve_egress("b", None, Some(1.0), 1, 1.5)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn double_and_lost_release_are_safe_noops() {
        let (s, _d) = store();
        let id = s
            .try_reserve_egress("a", Some(100_000), None, 10, 0.0)
            .unwrap()
            .unwrap();
        s.release_egress("a", id);
        s.release_egress("a", id);
        assert_eq!(s.reservation_count("a"), 0);
    }

    #[test]
    fn independent_reservations_release_individually() {
        let (s, _d) = store();
        let id1 = s
            .try_reserve_egress("a", Some(100_000), None, 10, 0.0)
            .unwrap()
            .unwrap();
        let _id2 = s
            .try_reserve_egress("a", Some(100_000), None, 10, 0.0)
            .unwrap()
            .unwrap();
        s.release_egress("a", id1);
        assert_eq!(s.reservation_count("a"), 1);
    }

    #[test]
    fn huge_reported_usage_saturates_instead_of_wrapping_under_the_budget() {
        let (s, _d) = store();
        s.record("a", u64::MAX, u64::MAX, f64::INFINITY, u64::MAX, 0)
            .unwrap();
        s.record("a", u64::MAX, 5, 1.0, u64::MAX, 0).unwrap();
        let usage = s.current("a");
        assert_eq!(usage.total_tokens(), u64::MAX);
        assert_eq!(usage.bytes_in, u64::MAX);
        assert!(usage.cost_usd.is_finite());
        assert!(
            s.try_reserve_egress("a", Some(u64::MAX - 1), None, u64::MAX, 0.0)
                .unwrap()
                .is_none()
        );
        assert!(
            s.try_reserve_egress("a", None, Some(1e300), 1, 0.0)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn period_usage_survives_a_run_reset_and_bounds_admission() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("u.json");
        let s = UsageStore::with_path(path.clone()).unwrap();
        let day = Some(BudgetPeriod::Day);
        s.record("a", 600, 0, 0.6, 0, 0).unwrap();
        s.record_period("a", BudgetPeriod::Day, 600, 0, 0.6);
        s.reset("a").unwrap();
        assert_eq!(s.current("a"), AgentUsage::default());
        assert_eq!(s.current_period("a", BudgetPeriod::Day).prompt_tokens, 600);
        assert_eq!(s.current_period("a", BudgetPeriod::Month).prompt_tokens, 0);
        assert!(
            s.try_reserve_egress_in("a", day, Some(1000), None, 500, 0.0)
                .unwrap()
                .is_none(),
            "the day's earlier run still counts"
        );
        assert!(
            s.try_reserve_egress("a", Some(1000), None, 500, 0.0)
                .unwrap()
                .is_some()
        );
        assert!(
            s.try_reserve_egress_in("a", day, None, Some(1.0), 1, 0.5)
                .unwrap()
                .is_none(),
            "reservations count against the period too"
        );

        let on_disk: UsageFile = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(on_disk.agents.is_empty());
        assert_eq!(on_disk.periods.len(), 1);
        assert!(s.all().unwrap().is_empty(), "periods are not agents");

        let stale = UsageFile {
            agents: HashMap::new(),
            periods: HashMap::from([(
                "a@day:2000-01-01".to_string(),
                AgentUsage {
                    prompt_tokens: 1,
                    ..Default::default()
                },
            )]),
        };
        let other = dir.path().join("v.json");
        std::fs::write(&other, serde_json::to_vec(&stale).unwrap()).unwrap();
        let v = UsageStore::with_path(other.clone()).unwrap();
        v.record_period("b", BudgetPeriod::Month, 1, 1, 0.0);
        v.flush().unwrap();
        let on_disk: UsageFile = serde_json::from_slice(&std::fs::read(&other).unwrap()).unwrap();
        assert_eq!(
            on_disk.periods.keys().collect::<Vec<_>>(),
            [&format!("b@{}", BudgetPeriod::Month.current_key())],
            "past periods are dropped"
        );
    }

    #[test]
    fn a_failed_write_keeps_the_changes_for_the_next_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("u.json");
        let s = UsageStore::with_path(path.clone()).unwrap();
        // A directory where the file should be: every write fails.
        std::fs::create_dir(&path).unwrap();
        s.record("a", 1, 2, 0.5, 0, 0).unwrap();
        assert!(s.flush().is_err());
        s.record("a", 10, 0, 0.0, 0, 0).unwrap();
        assert_eq!(s.current("a").prompt_tokens, 11);

        std::fs::remove_dir(&path).unwrap();
        s.flush().unwrap();
        let on_disk: UsageFile = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(on_disk.agents["a"].prompt_tokens, 11);
        assert_eq!(on_disk.agents["a"].requests, 2);
    }
}
