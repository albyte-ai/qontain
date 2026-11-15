//! A budget store that admits nothing, standing in for a shared budget
//! that cannot be reached, whose ceiling is reached, or that fails outright.
//!
//! Declared as `mod common { pub mod budget_stores; }`.
#![allow(dead_code)]

use qontain::spec::Budget;
use qontain::state::budget_store::{BudgetStore, Reserve};
use qontain::state::usage::ReservationId;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How a [`RefusingBudgets`] answers every reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The lease has expired: [`Reserve::Unavailable`].
    Unavailable,
    /// The aggregate cost ceiling is reached: [`Reserve::CeilingReached`].
    CeilingReached,
    /// The store itself fails: an error.
    Fails,
}

/// The error a [`Refusal::Fails`] store returns.
pub const STORE_ERROR: &str = "budget store backend failed";
const RESERVATION_TTL: Duration = Duration::from_secs(60);

/// A budget store that reserves nothing, and counts the reservations it
/// was asked for and the breaker changes it was told of.
pub struct RefusingBudgets {
    refusal: Refusal,
    asked: AtomicUsize,
    breaker_sets: Mutex<Vec<bool>>,
}

impl RefusingBudgets {
    pub fn new(refusal: Refusal) -> Arc<Self> {
        Arc::new(Self {
            refusal,
            asked: AtomicUsize::new(0),
            breaker_sets: Mutex::default(),
        })
    }

    /// Reservations asked for so far, egress and tool calls together.
    pub fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }

    /// Every `breaker_set` the broker called, in order.
    pub fn breaker_sets(&self) -> Vec<bool> {
        self.breaker_sets.lock().unwrap().clone()
    }

    fn refuse(&self) -> anyhow::Result<Reserve> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        match self.refusal {
            Refusal::Unavailable => Ok(Reserve::Unavailable),
            Refusal::CeilingReached => Ok(Reserve::CeilingReached),
            Refusal::Fails => Err(anyhow::anyhow!(STORE_ERROR)),
        }
    }
}

#[async_trait::async_trait]
impl BudgetStore for RefusingBudgets {
    fn try_reserve_egress(
        &self,
        _agent: &str,
        _budget: Option<&Budget>,
        _est_tokens: u64,
        _est_cost: f64,
    ) -> anyhow::Result<Reserve> {
        self.refuse()
    }

    fn force_reserve_egress(
        &self,
        _agent: &str,
        _est_tokens: u64,
        _est_cost: f64,
    ) -> anyhow::Result<Reserve> {
        self.refuse()
    }

    fn has_ceiling(&self) -> bool {
        self.refusal == Refusal::CeilingReached
    }

    fn refresh_egress(&self, _agent: &str, _id: ReservationId) -> bool {
        false
    }

    fn release_egress(&self, _agent: &str, _id: ReservationId) {}

    fn try_reserve_tool_call(
        &self,
        _agent: &str,
        _max_calls: Option<u64>,
    ) -> anyhow::Result<Reserve> {
        self.refuse()
    }

    fn commit_tool_call(&self, _agent: &str, _id: ReservationId) {}

    fn release_tool_call(&self, _agent: &str, _id: ReservationId) {}

    fn reservation_ttl(&self) -> Duration {
        RESERVATION_TTL
    }

    fn breaker_set(&self, tripped: bool) {
        self.breaker_sets.lock().unwrap().push(tripped);
    }
}
