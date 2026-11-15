//! A [`LeaseBackend`] in this process's memory: brokers in one process
//! sharing budgets, and the reference the Redis scripts implement.

use super::{Amounts, Fleet, LeaseBackend, LeaseState, Limits, Registration, Report, budget_key};
use anyhow::Result;
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// An in-process [`LeaseBackend`], for one host and for tests.
#[derive(Default)]
pub struct MemoryBackend {
    state: Mutex<State>,
    unreachable: AtomicBool,
}

#[derive(Default)]
struct State {
    budgets: HashMap<String, Record>,
    fleets: HashMap<String, FleetRecord>,
}

struct Record {
    run: String,
    limits: Limits,
    committed: Amounts,
    leases: HashMap<String, (Amounts, Instant)>,
}

#[derive(Default)]
struct FleetRecord {
    run: Option<String>,
    ceiling: Option<f64>,
    fleet: Fleet,
}

impl MemoryBackend {
    /// Fail every call, as an unreachable store would.
    pub fn set_unreachable(&self, unreachable: bool) {
        self.unreachable.store(unreachable, Ordering::SeqCst);
    }

    fn state(&self) -> Result<std::sync::MutexGuard<'_, State>> {
        if self.unreachable.load(Ordering::SeqCst) {
            anyhow::bail!("budget store unreachable");
        }
        Ok(self.state.lock().unwrap_or_else(|p| p.into_inner()))
    }
}

/// The lease a broker holds after a report on one ceiling, given what is
/// `[committed, leased to others, its unspent lease, wanted]`: its unspent
/// lease (never more than is left), topped up to the smaller of `slice` of
/// the limit and an even share of what is left between twice the brokers;
/// when that does not cover `want`, up to `want` as far as what is left
/// allows. Never more than is left, so leases together stay within the
/// limit.
fn lease_after(limit: f64, held: [f64; 4], brokers: u32, slice: f64, whole: bool) -> f64 {
    let [committed, others, unspent, want] = held;
    let pool = (limit - committed - others).max(0.0);
    let mut target = (limit * slice).min(pool / (2.0 * f64::from(brokers.max(1))));
    if target < want {
        target = want.min(pool);
    }
    if whole {
        target = target.floor();
    }
    unspent.min(pool).max(target)
}

#[async_trait::async_trait]
impl LeaseBackend for MemoryBackend {
    async fn register(
        &self,
        group: &str,
        agent: &str,
        limits: &Limits,
        run: &str,
    ) -> Result<Registration> {
        let mut state = self.state()?;
        let key = budget_key(group, agent);
        let fresh = || Record {
            run: run.to_string(),
            limits: *limits,
            committed: Amounts::default(),
            leases: HashMap::new(),
        };
        match state.budgets.get(&key) {
            None => {
                state.budgets.insert(key, fresh());
                Ok(Registration::Created)
            }
            Some(record) if record.run != run => {
                state.budgets.insert(key, fresh());
                Ok(Registration::Reset)
            }
            Some(record) if record.limits.encode() != limits.encode() => {
                Ok(Registration::Mismatch(record.limits))
            }
            Some(_) => Ok(Registration::Joined),
        }
    }

    async fn report(
        &self,
        group: &str,
        agent: &str,
        report: &Report<'_>,
    ) -> Result<Option<LeaseState>> {
        let mut state = self.state()?;
        let now = Instant::now();
        let State { budgets, fleets } = &mut *state;
        let Some(record) = budgets.get_mut(&budget_key(group, agent)) else {
            return Ok(None);
        };
        if record.run != report.run {
            return Ok(None);
        }
        record.leases.retain(|_, (_, expires)| *expires > now);
        let mut unspent = record
            .leases
            .remove(report.broker)
            .map(|(lease, _)| lease)
            .unwrap_or_default();
        let mut others = Amounts::default();
        for (lease, _) in record.leases.values() {
            others.add(lease);
        }
        let brokers = record.leases.len() as u32 + 1;
        record.committed.add(&report.used);
        unspent.sub(&report.used);
        let fleet = {
            let fleet = fleets.entry(group.to_string()).or_default();
            if report.fleet_spend {
                fleet.fleet.committed_cost =
                    super::finite_sum(fleet.fleet.committed_cost, report.used.cost);
            }
            if report
                .fleet_ceiling
                .is_some_and(|ceiling| fleet.fleet.committed_cost >= ceiling)
                && !fleet.fleet.tripped
            {
                fleet.fleet.tripped = true;
                fleet.fleet.generation += 1;
            }
            fleet.fleet
        };
        let mut lease = Amounts::default();
        if !report.release {
            let limits = record.limits;
            let c = &record.committed;
            let after =
                |limit: f64, held, whole| lease_after(limit, held, brokers, report.slice, whole);
            let (w, u) = (&report.want, &unspent);
            if let Some(limit) = limits.tokens {
                let held = [c.tokens, others.tokens, u.tokens, w.tokens].map(|v| v as f64);
                lease.tokens = after(limit as f64, held, true) as u64;
            }
            if let Some(limit) = limits.cost {
                lease.cost = after(limit, [c.cost, others.cost, u.cost, w.cost], false);
            }
            if let Some(limit) = limits.tool_calls {
                let held = [c.tool_calls, others.tool_calls, u.tool_calls, w.tool_calls];
                lease.tool_calls = after(limit as f64, held.map(|v| v as f64), true) as u64;
            }
            record
                .leases
                .insert(report.broker.to_string(), (lease, now + report.ttl));
        }
        Ok(Some(LeaseState {
            lease,
            committed: record.committed,
            brokers: record.leases.len().max(1) as u32,
            fleet,
        }))
    }

    async fn register_fleet(&self, group: &str, ceiling: Option<f64>, run: &str) -> Result<Fleet> {
        let mut state = self.state()?;
        let fleet = state.fleets.entry(group.to_string()).or_default();
        if fleet.run.as_deref() != Some(run) {
            fleet.run = Some(run.to_string());
            fleet.ceiling = ceiling;
            fleet.fleet.committed_cost = 0.0;
            fleet.fleet.tripped = false;
            fleet.fleet.generation += 1;
        } else if fleet.ceiling != ceiling {
            anyhow::bail!(
                "max_total_cost_usd: group {group} has {}, this broker {}",
                show_ceiling(fleet.ceiling),
                show_ceiling(ceiling)
            );
        }
        Ok(fleet.fleet)
    }

    async fn fleet(&self, group: &str, set: Option<bool>) -> Result<Fleet> {
        let mut state = self.state()?;
        let fleet = state.fleets.entry(group.to_string()).or_default();
        if let Some(tripped) = set {
            fleet.fleet.tripped = tripped;
            fleet.fleet.generation += 1;
        }
        Ok(fleet.fleet)
    }
}

pub(super) fn show_ceiling(ceiling: Option<f64>) -> String {
    ceiling.map_or_else(|| "none".into(), |c| c.to_string())
}
