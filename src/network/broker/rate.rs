//! Per-agent rate limits (`budget.requests_per_minute`,
//! `budget.tokens_per_minute`): token buckets holding a minute's worth,
//! full at first and refilled continuously. A request larger than a whole
//! bucket is admitted only when the bucket is full, and leaves it in debt,
//! so the long-run rate still holds. Buckets are process-local, like
//! in-flight reservations.

use crate::spec::Budget;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A bucket holds this long's worth of its rate, and refills over it.
const BUCKET_PERIOD: Duration = Duration::from_secs(60);
/// The shortest retry a refusal advises.
const MIN_RETRY_AFTER_SECS: u64 = 1;

struct Bucket {
    capacity: f64,
    level: f64,
    updated: Instant,
}

impl Bucket {
    fn new(capacity: f64, now: Instant) -> Self {
        Self {
            capacity,
            level: capacity,
            updated: now,
        }
    }

    /// Refill up to `now`, adopting a changed capacity.
    fn refill(&mut self, capacity: f64, now: Instant) {
        if capacity != self.capacity {
            self.level = self.level.min(capacity);
            self.capacity = capacity;
        }
        let elapsed = now.saturating_duration_since(self.updated).as_secs_f64();
        let refilled = elapsed * self.capacity / BUCKET_PERIOD.as_secs_f64();
        self.level = (self.level + refilled).min(self.capacity);
        self.updated = now;
    }

    /// How long until `amount` can be taken; zero if it can now. A bucket
    /// that never refills (a zero limit) asks for a whole period.
    fn wait_for(&self, amount: f64) -> Duration {
        if self.capacity <= 0.0 {
            return BUCKET_PERIOD;
        }
        let needed = amount.min(self.capacity) - self.level;
        if needed <= 0.0 {
            return Duration::ZERO;
        }
        BUCKET_PERIOD.mul_f64(needed / self.capacity)
    }
}

#[derive(Default)]
struct AgentBuckets {
    requests: Option<Bucket>,
    tokens: Option<Bucket>,
}

/// A refusal: what ran out, and when to retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Limited {
    pub what: &'static str,
    /// Whole seconds, at least one.
    pub retry_after_secs: u64,
}

#[derive(Default)]
pub(super) struct RateLimits {
    agents: Mutex<HashMap<String, AgentBuckets>>,
}

fn bucket(slot: &mut Option<Bucket>, limit: Option<f64>, now: Instant) -> Option<&mut Bucket> {
    match limit {
        None => {
            *slot = None;
            None
        }
        Some(capacity) => {
            let b = slot.get_or_insert_with(|| Bucket::new(capacity, now));
            b.refill(capacity, now);
            Some(b)
        }
    }
}

impl RateLimits {
    /// Admit one request estimated at `tokens` under the budget's rate
    /// limits, or say why not and when to retry. Nothing is taken from
    /// either bucket unless both admit it.
    pub fn admit(&self, agent: &str, budget: &Budget, tokens: u64) -> Result<(), Limited> {
        self.admit_at(agent, budget, tokens, Instant::now())
    }

    fn admit_at(
        &self,
        agent: &str,
        budget: &Budget,
        tokens: u64,
        now: Instant,
    ) -> Result<(), Limited> {
        let rpm = budget.requests_per_minute.map(f64::from);
        let tpm = budget.tokens_per_minute.map(|t| t as f64);
        if rpm.is_none() && tpm.is_none() {
            return Ok(());
        }
        let mut agents = self.agents.lock().unwrap_or_else(|e| e.into_inner());
        let buckets = agents.entry(agent.to_string()).or_default();
        let tokens = tokens as f64;
        let mut wait = (Duration::ZERO, "");
        if let Some(b) = bucket(&mut buckets.requests, rpm, now) {
            wait = wait.max((b.wait_for(1.0), "requests_per_minute"));
        }
        if let Some(b) = bucket(&mut buckets.tokens, tpm, now) {
            wait = wait.max((b.wait_for(tokens), "tokens_per_minute"));
        }
        if !wait.0.is_zero() {
            return Err(Limited {
                what: wait.1,
                retry_after_secs: (wait.0.as_secs_f64().ceil() as u64).max(MIN_RETRY_AFTER_SECS),
            });
        }
        if let Some(b) = &mut buckets.requests {
            b.level -= 1.0;
        }
        if let Some(b) = &mut buckets.tokens {
            b.level -= tokens;
        }
        Ok(())
    }

    /// Give back tokens admitted on an estimate the response came in under.
    pub fn refund_tokens(&self, agent: &str, tokens: u64) {
        if tokens == 0 {
            return;
        }
        let mut agents = self.agents.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(b) = agents.get_mut(agent).and_then(|a| a.tokens.as_mut()) {
            b.level = (b.level + tokens as f64).min(b.capacity);
        }
    }
}

#[cfg(test)]
mod tests;
