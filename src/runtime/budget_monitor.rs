use crate::spec::{Budget, BudgetAction, BudgetViolation, UsageTracker};
use crate::state::StateStore;
use crate::state::usage::UsageStore;
use anyhow::Result;
use std::time::Duration;

pub struct BudgetMonitor {
    state: StateStore,
    usage: UsageStore,
    check_interval: Duration,
}

impl BudgetMonitor {
    pub fn new(state: StateStore) -> Result<Self> {
        Ok(Self {
            state,
            usage: UsageStore::new()?,
            check_interval: Duration::from_secs(10),
        })
    }

    pub fn with_interval(state: StateStore, interval: Duration) -> Self {
        Self {
            state,
            usage: UsageStore::new().expect("usage store"),
            check_interval: interval,
        }
    }

    /// Construct with an explicit usage store (tests / custom setups).
    pub fn with_usage(state: StateStore, usage: UsageStore, interval: Duration) -> Self {
        Self {
            state,
            usage,
            check_interval: interval,
        }
    }

    /// Watch the given agents until every one of them has exited.
    /// Enforces all budget dimensions: token/cost/tool-call usage is loaded
    /// from the shared UsageStore (populated by the broker), and duration
    /// from the recorded start time. Honors `on_exceed`: Stop -> SIGKILL,
    /// Pause -> SIGSTOP, Warn -> log only.
    pub async fn run(&self, budgets: Vec<(String, String, Budget, u64)>) {
        loop {
            tokio::time::sleep(self.check_interval).await;

            let mut any_alive = false;

            for (agent_id, agent_name, budget, started_at) in &budgets {
                let Ok(Some(agent)) = self.state.get_agent(agent_id) else {
                    continue;
                };
                if !self.state.is_agent_alive(agent.pid) {
                    continue;
                }
                any_alive = true;

                // Load real usage (broker-populated) so token/cost/tool
                // budgets are actually enforced, not just duration. An
                // all-zero tracker here only ever tripped max_duration_secs.
                // Usage is keyed by agent NAME (what the broker records
                // under), distinct from the agent id used for signaling.
                let recorded = self.usage.get(agent_name).unwrap_or_default();
                let tracker = UsageTracker {
                    tokens_used: recorded.total_tokens(),
                    cost_usd: recorded.cost_usd,
                    tool_calls: recorded.tool_calls,
                    started_at: Some(*started_at),
                };

                if let Some(violation) = tracker.check_budget(budget) {
                    self.enforce(agent_id, agent.pid, &violation, &budget.on_exceed);
                }
            }

            if !any_alive {
                tracing::info!("All monitored agents have exited; budget monitor stopping");
                return;
            }
        }
    }

    fn enforce(
        &self,
        agent_id: &str,
        pid: u32,
        violation: &BudgetViolation,
        action: &BudgetAction,
    ) {
        let nix_pid = nix::unistd::Pid::from_raw(pid as i32);
        match action {
            BudgetAction::Warn => {
                tracing::warn!(agent = %agent_id, %violation, "Budget exceeded (warn only)");
            }
            BudgetAction::Pause => {
                tracing::warn!(agent = %agent_id, %violation, "Budget exceeded — pausing agent");
                let _ = nix::sys::signal::kill(nix_pid, nix::sys::signal::Signal::SIGSTOP);
            }
            BudgetAction::Stop => {
                tracing::warn!(agent = %agent_id, %violation, "Budget exceeded — killing agent");
                let _ = nix::sys::signal::kill(nix_pid, nix::sys::signal::Signal::SIGKILL);
                let _ = self.state.remove_agent(agent_id);
                tracing::info!(agent = %agent_id, pid, "Agent killed by budget monitor");
            }
        }
    }
}
