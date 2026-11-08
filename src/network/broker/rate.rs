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
        self.level = (self.level + elapsed * self.capacity / 60.0).min(self.capacity);
        self.updated = now;
    }

    /// How long until `amount` can be taken; zero if it can now.
    fn wait_for(&self, amount: f64) -> Duration {
        let needed = amount.min(self.capacity) - self.level;
        if needed <= 0.0 {
            return Duration::ZERO;
        }
        Duration::from_secs_f64(needed * 60.0 / self.capacity)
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
                retry_after_secs: wait.0.as_secs_f64().ceil().max(1.0) as u64,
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
mod tests {
    use super::*;

    fn budget(rpm: Option<u32>, tpm: Option<u64>) -> Budget {
        Budget {
            requests_per_minute: rpm,
            tokens_per_minute: tpm,
            ..Default::default()
        }
    }

    #[test]
    fn a_burst_over_the_request_rate_waits_for_the_refill() {
        let limits = RateLimits::default();
        let b = budget(Some(3), None);
        let t0 = Instant::now();
        for _ in 0..3 {
            limits.admit_at("a", &b, 0, t0).unwrap();
        }
        let refused = limits.admit_at("a", &b, 0, t0).unwrap_err();
        assert_eq!(refused.what, "requests_per_minute");
        assert_eq!(refused.retry_after_secs, 20, "one request every 20 s");
        assert!(limits.admit_at("b", &b, 0, t0).is_ok(), "per agent");
        assert!(
            limits
                .admit_at("a", &b, 0, t0 + Duration::from_secs(19))
                .is_err()
        );
        assert!(
            limits
                .admit_at("a", &b, 0, t0 + Duration::from_secs(20))
                .is_ok()
        );
    }

    #[test]
    fn tokens_are_taken_on_the_estimate_refunded_and_may_go_into_debt() {
        let limits = RateLimits::default();
        let b = budget(Some(100), Some(6000));
        let t0 = Instant::now();
        limits.admit_at("a", &b, 4000, t0).unwrap();
        let refused = limits.admit_at("a", &b, 4000, t0).unwrap_err();
        assert_eq!(refused.what, "tokens_per_minute");
        assert_eq!(refused.retry_after_secs, 20);
        limits.refund_tokens("a", 3000);
        limits.admit_at("a", &b, 4000, t0).unwrap();

        let big = RateLimits::default();
        big.admit_at("a", &b, 10_000, t0).unwrap();
        let refused = big.admit_at("a", &b, 1, t0).unwrap_err();
        assert_eq!(
            refused.retry_after_secs, 41,
            "4000 tokens of debt plus one, at 100 a second"
        );
    }

    #[test]
    fn a_refusal_takes_nothing_and_no_limit_admits_everything() {
        let limits = RateLimits::default();
        let b = budget(Some(1), Some(10));
        let t0 = Instant::now();
        assert!(limits.admit_at("a", &b, 20, t0).is_ok());
        assert_eq!(
            limits.admit_at("a", &b, 1, t0).unwrap_err().what,
            "tokens_per_minute"
        );
        let unlimited = budget(None, None);
        for _ in 0..1000 {
            limits.admit_at("a", &unlimited, u64::MAX, t0).unwrap();
        }
    }
}
