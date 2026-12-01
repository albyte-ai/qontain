//! Which agent a request comes from: the policy table keyed by source IP,
//! and the wait for agents whose policy is not registered yet.

use super::{AgentPolicy, BrokerState, Credential, UNKNOWN_AGENT, host};
use crate::network::provider::endpoints::is_rewritten_segment;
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
    pub allowlist: host::Allowlist,
    /// `unmetered` as (host, path prefix).
    pub unmetered: Vec<(String, String)>,
}

impl Registered {
    pub fn agent(&self) -> &str {
        &self.policy.agent_name
    }

    /// What the allowlist says about a request.
    pub fn check(&self, host: &str, method: &str, path: &str) -> host::Verdict {
        self.allowlist.check(host, method, path)
    }

    /// The MCP server granted under `name`, if any.
    pub fn mcp_server(&self, name: &str) -> Option<&super::McpServer> {
        self.policy.mcp.iter().find(|s| s.name() == name)
    }

    /// The credential the broker injects for `host`, if any.
    pub fn credential_for(&self, host: &str) -> Option<&Credential> {
        self.policy.credentials.iter().find(|c| c.applies_to(host))
    }

    /// Whether the agent's spec allows this unmetered endpoint: an entry
    /// for the host (any port) whose prefix is a whole-segment prefix of
    /// `path`. A path with a segment the upstream URL rewrites never
    /// matches: the upstream could resolve it outside the prefix.
    pub fn allows_unmetered(&self, host: &str, path: &str) -> bool {
        let without_port = |h: &str| h.rsplit_once(':').map_or(h, |(name, _)| name).to_string();
        let name = without_port(host);
        let path = path.trim_start_matches('/');
        if path.split('/').any(is_rewritten_segment) {
            return false;
        }
        self.unmetered.iter().any(|(h, prefix)| {
            without_port(h) == name && host::segment_prefix(prefix.trim_end_matches('/'), path)
        })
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
        let mut hosts = std::collections::HashSet::new();
        for credential in &policy.credentials {
            if !hosts.insert(credential.host()) {
                anyhow::bail!(
                    "agent '{}' has two credentials for {}",
                    policy.agent_name,
                    credential.host()
                );
            }
        }
        let mut servers = std::collections::HashSet::new();
        for server in &policy.mcp {
            if !servers.insert(server.name()) {
                anyhow::bail!(
                    "agent '{}' has two MCP servers named {}",
                    policy.agent_name,
                    server.name()
                );
            }
        }
        let unmetered = policy
            .unmetered
            .iter()
            .map(|entry| {
                crate::spec::credentials::split_unmetered(entry).ok_or_else(|| {
                    anyhow::anyhow!(
                        "agent '{}': invalid unmetered entry {entry:?}",
                        policy.agent_name
                    )
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let registered = Arc::new(Registered {
            allowlist: policy.allowlist(),
            unmetered,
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
#[must_use = "dropping the guard at once ends the announcement it makes"]
pub struct RegistrationGuard {
    state: Arc<BrokerState>,
}

impl RegistrationGuard {
    pub(super) fn new(state: Arc<BrokerState>) -> Self {
        state.attribution.expect();
        Self { state }
    }
}

impl Drop for RegistrationGuard {
    fn drop(&mut self) {
        self.state.attribution.done();
    }
}

#[cfg(test)]
mod tests;
