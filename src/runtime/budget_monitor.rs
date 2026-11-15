//! Enforcing budgets on running agents: usage the broker recorded and time
//! since start, checked on an interval, with each budget's `on_exceed`.

use crate::runtime::AgentControl;
use crate::spec::{Budget, BudgetAction, BudgetViolation, UsageTracker};
use crate::state::StateStore;
use crate::state::usage::{AgentUsage, UsageStore};
use anyhow::Result;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// An agent whose budget is enforced.
#[derive(Debug, Clone)]
pub struct MonitoredAgent {
    /// Runtime id, for stopping or pausing it.
    pub id: String,
    /// Name, which usage is recorded under.
    pub name: String,
    pub budget: Budget,
    /// Seconds since the epoch, for `max_duration_secs`.
    pub started_at: u64,
}

pub struct BudgetMonitor {
    control: Arc<dyn AgentControl>,
    usage: UsageStore,
    check_interval: Duration,
    /// Agents already paused for on_exceed=pause. Usage is monotonic, so a
    /// paused agent never comes back under budget: it is paused once and
    /// no longer counts as working, or the monitor would never finish.
    paused: Mutex<HashSet<String>>,
}

/// What one check found about an agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Watched {
    /// Running, or not known to have stopped: keep watching.
    Working,
    /// Exited or paused: nothing more to enforce.
    Done,
}

impl BudgetMonitor {
    pub fn new(control: Arc<dyn AgentControl>, usage: UsageStore, interval: Duration) -> Self {
        Self {
            control,
            usage,
            check_interval: interval,
            paused: Mutex::new(HashSet::new()),
        }
    }

    /// Enforce through a runtime reading `state`, with the default usage
    /// store.
    pub fn with_interval(state: StateStore, interval: Duration) -> anyhow::Result<Self> {
        Self::with_usage(state, UsageStore::new()?, interval)
    }

    /// Enforce through a runtime reading `state`, with usage from `usage`.
    pub fn with_usage(
        state: StateStore,
        usage: UsageStore,
        interval: Duration,
    ) -> anyhow::Result<Self> {
        let runtime = crate::runtime::ContainerRuntime::with_state(state)?;
        Ok(Self::new(Arc::new(runtime), usage, interval))
    }

    /// Watch the given agents until every one of them has exited or been
    /// paused. Token, cost and tool-call usage comes from the usage store
    /// the broker fills; duration from the start time. Honors `on_exceed`:
    /// stop, pause, or warn only.
    pub async fn run(&self, agents: Vec<MonitoredAgent>) {
        loop {
            tokio::time::sleep(self.check_interval).await;
            let mut any_working = false;
            for agent in &agents {
                if self.check(agent).await == Watched::Working {
                    any_working = true;
                }
            }
            if !any_working {
                tracing::info!("All monitored agents have exited; budget monitor stopping");
                return;
            }
        }
    }

    /// Check one agent and enforce its budget if it is over.
    async fn check(&self, agent: &MonitoredAgent) -> Watched {
        if self.is_paused(&agent.id) {
            return Watched::Done;
        }
        match self.control.is_running(&agent.id).await {
            Ok(true) => {}
            Ok(false) => return Watched::Done,
            Err(e) => {
                tracing::warn!(agent = %agent.name, error = %e, "Cannot tell whether the agent runs");
                return Watched::Working;
            }
        }
        if let Some(violation) = self.tracker(agent).check_budget(&agent.budget) {
            self.enforce(agent, &violation).await;
        }
        Watched::Working
    }

    /// The agent's usage as its budget counts it: a period budget's spend
    /// limits count the whole period; tool calls and duration this run.
    fn tracker(&self, agent: &MonitoredAgent) -> UsageTracker {
        let recorded = or_last_seen(&agent.name, self.usage.get(&agent.name), || {
            self.usage.current(&agent.name)
        });
        let spend = match agent.budget.period {
            Some(period) => or_last_seen(
                &agent.name,
                self.usage.get_period(&agent.name, period),
                || self.usage.current_period(&agent.name, period),
            ),
            None => recorded.clone(),
        };
        UsageTracker {
            tokens_used: spend.total_tokens(),
            cost_usd: spend.cost_usd,
            tool_calls: recorded.tool_calls,
            started_at: Some(agent.started_at),
        }
    }

    fn is_paused(&self, id: &str) -> bool {
        self.paused
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(id)
    }

    async fn enforce(&self, agent: &MonitoredAgent, violation: &BudgetViolation) {
        match agent.budget.on_exceed {
            BudgetAction::Warn => {
                tracing::warn!(agent = %agent.name, %violation, "Budget exceeded (warn only)");
            }
            BudgetAction::Pause => {
                tracing::warn!(agent = %agent.name, %violation, "Budget exceeded: pausing agent");
                self.pause(agent).await;
            }
            BudgetAction::Stop => {
                tracing::warn!(agent = %agent.name, %violation, "Budget exceeded: stopping agent");
                self.stop(agent).await;
            }
        }
    }

    /// Pause the agent, or stop it if it cannot be paused: an agent over
    /// budget is never left running.
    async fn pause(&self, agent: &MonitoredAgent) {
        match self.control.pause(&agent.id).await {
            Ok(()) => {
                self.paused
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(agent.id.clone());
            }
            Err(e) => {
                tracing::warn!(agent = %agent.name, error = %e, "Cannot pause; stopping instead");
                self.stop(agent).await;
            }
        }
    }

    async fn stop(&self, agent: &MonitoredAgent) {
        match self.control.stop(&agent.id).await {
            Ok(()) => tracing::info!(agent = %agent.name, "Agent stopped by budget monitor"),
            Err(e) => tracing::error!(agent = %agent.name, error = %e, "Cannot stop agent"),
        }
    }
}

/// Usage read from the store, or, when it cannot be read, the last usage
/// this process saw: never zero, which would let an agent over budget run
/// on.
fn or_last_seen(
    name: &str,
    read: Result<AgentUsage>,
    last_seen: impl FnOnce() -> AgentUsage,
) -> AgentUsage {
    read.unwrap_or_else(|e| {
        tracing::warn!(agent = %name, error = %e, "Cannot read usage; using the last seen");
        last_seen()
    })
}

/// Run a monitor in the background until its agents are done.
pub fn spawn(monitor: BudgetMonitor, agents: Vec<MonitoredAgent>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move { monitor.run(agents).await })
}

/// Enforce through a fresh runtime over the default state store, for
/// callers that have no runtime handle (`qontain run`).
pub async fn default_control() -> Result<Arc<dyn AgentControl>> {
    Ok(Arc::new(crate::runtime::ContainerRuntime::new().await?))
}

#[cfg(test)]
mod tests;
