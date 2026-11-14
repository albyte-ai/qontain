//! What a budgeted agent has in flight: a cap on its concurrent egress
//! requests, and keeping a long response's reservation alive.
//!
//! Each request is admitted on its estimate, so a burst of N requests that
//! each overrun their estimate overshoots the budget N times over; the cap
//! bounds N. A reservation that is not refreshed expires (so a request
//! that died cannot hold budget forever); a response still being relayed is
//! refreshed so it keeps counting until it is metered.

use crate::state::budget_store::BudgetStore;
use crate::state::usage::ReservationId;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Refreshes per reservation lifetime: enough that one late tick cannot
/// let a reservation lapse.
const REFRESHES_PER_TTL: u32 = 4;
/// The shortest refresh period, for stores with a near-zero TTL.
const MIN_REFRESH_INTERVAL: Duration = Duration::from_millis(1);

/// In-flight egress requests per agent.
#[derive(Default)]
pub(super) struct InFlight {
    counts: Mutex<HashMap<String, u32>>,
}

impl InFlight {
    /// Take one of `agent`'s `limit` slots, or None if all are taken. The
    /// slot is freed when the returned guard is dropped.
    pub fn acquire(self: &Arc<Self>, agent: &str, limit: u32) -> Option<Slot> {
        let mut counts = self.counts.lock().unwrap_or_else(|p| p.into_inner());
        let count = counts.entry(agent.to_string()).or_default();
        if *count >= limit {
            return None;
        }
        *count += 1;
        Some(Slot {
            in_flight: self.clone(),
            agent: agent.to_string(),
        })
    }

    #[cfg(test)]
    pub fn count(&self, agent: &str) -> u32 {
        let counts = self.counts.lock().unwrap_or_else(|p| p.into_inner());
        counts.get(agent).copied().unwrap_or(0)
    }
}

/// One held slot; see [`InFlight::acquire`].
pub(super) struct Slot {
    in_flight: Arc<InFlight>,
    agent: String,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut counts = self
            .in_flight
            .counts
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(count) = counts.get_mut(&self.agent) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.agent);
            }
        }
    }
}

/// Refreshes a reservation until dropped.
pub(super) struct Refresher(tokio::task::JoinHandle<()>);

impl Refresher {
    /// Refresh `id` [`REFRESHES_PER_TTL`] times per TTL, so it never
    /// expires while the request it belongs to is in progress.
    pub fn start(state: Arc<super::BrokerState>, agent: String, id: ReservationId) -> Self {
        let every = refresh_interval(state.budgets());
        Self(tokio::spawn(async move {
            let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
            loop {
                ticker.tick().await;
                if !state.budgets().refresh_egress(&agent, id) {
                    return;
                }
            }
        }))
    }
}

impl Drop for Refresher {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn refresh_interval(budgets: &dyn BudgetStore) -> Duration {
    (budgets.reservation_ttl() / REFRESHES_PER_TTL).max(MIN_REFRESH_INTERVAL)
}

#[cfg(test)]
mod tests;
