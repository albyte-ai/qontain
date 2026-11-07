//! Which agent a request comes from: the policy table keyed by source IP,
//! and the wait for agents whose policy is not registered yet.

use super::{AgentPolicy, BrokerState, UNKNOWN_AGENT, host};
use anyhow::Result;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::{Notify, RwLock};

/// How long a request from an unknown address waits for a pending agent's
/// registration: the agent can call the broker before its start returns.
const REGISTRATION_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// A registered policy with its allowlist normalized once.
#[derive(Debug)]
pub(super) struct Registered {
    pub policy: AgentPolicy,
    pub allowed_hosts: Vec<String>,
}

impl Registered {
    pub fn agent(&self) -> &str {
        &self.policy.agent_name
    }

    pub fn allows(&self, host: &str) -> bool {
        host::host_allowed(&self.allowed_hosts, host)
    }
}

#[derive(Default)]
pub(super) struct Attribution {
    by_ip: RwLock<HashMap<String, Arc<Registered>>>,
    pending: AtomicUsize,
    changed: Notify,
}

impl Attribution {
    pub async fn register(&self, policy: AgentPolicy) -> Result<()> {
        if policy.agent_name == UNKNOWN_AGENT {
            anyhow::bail!("'{UNKNOWN_AGENT}' is reserved and cannot name an agent");
        }
        let registered = Arc::new(Registered {
            allowed_hosts: host::normalize_allowlist(&policy.allowed_hosts),
            policy,
        });
        let agent = registered.agent().to_string();
        {
            let mut by_ip = self.by_ip.write().await;
            for ip in &registered.policy.source_ips {
                if let Some(owner) = by_ip.get(ip)
                    && owner.agent() != agent
                {
                    anyhow::bail!(
                        "Address {ip} is already attributed to agent '{}'",
                        owner.agent()
                    );
                }
            }
            by_ip.retain(|_, p| p.agent() != agent);
            for ip in &registered.policy.source_ips {
                by_ip.insert(ip.clone(), registered.clone());
            }
        }
        self.changed.notify_waiters();
        Ok(())
    }

    pub async fn unregister(&self, agent: &str) {
        self.by_ip.write().await.retain(|_, p| p.agent() != agent);
        self.changed.notify_waiters();
    }

    pub fn expect(&self) {
        self.pending.fetch_add(1, Ordering::SeqCst);
    }

    /// One expected registration ended. Never goes below zero.
    pub fn done(&self) {
        let mut current = self.pending.load(Ordering::SeqCst);
        while current > 0 {
            match self.pending.compare_exchange_weak(
                current,
                current - 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        self.changed.notify_waiters();
    }

    /// The policy for a source address. While an agent is being started, an
    /// unknown address may be that agent, so wait (up to the grace period)
    /// for registrations to change or for no start to be pending.
    pub async fn policy_for(&self, source_ip: &str) -> Option<Arc<Registered>> {
        let deadline = tokio::time::Instant::now() + REGISTRATION_GRACE;
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Some(policy) = self.by_ip.read().await.get(source_ip) {
                return Some(policy.clone());
            }
            if self.pending.load(Ordering::SeqCst) == 0 {
                return None;
            }
            if tokio::time::timeout_at(deadline, changed).await.is_err() {
                return None;
            }
        }
    }
}

/// An announced agent start; see `EgressBroker::expect_registration`.
/// Dropping it ends the announcement, so a failed start cannot leave
/// requests waiting.
pub struct RegistrationGuard {
    state: Arc<BrokerState>,
}

impl RegistrationGuard {
    pub(super) fn new(state: Arc<BrokerState>) -> Self {
        state.attribution.expect();
        Self { state }
    }

    /// End the announcement now; the same as dropping the guard.
    pub fn done(self) {}
}

impl Drop for RegistrationGuard {
    fn drop(&mut self) {
        self.state.attribution.done();
    }
}
