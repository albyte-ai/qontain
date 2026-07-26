use crate::spec::{Budget, BudgetAction, BudgetViolation, UsageTracker};
use crate::state::StateStore;
use anyhow::Result;
use std::time::Duration;

pub struct BudgetMonitor {
    state: StateStore,
    check_interval: Duration,
}

impl BudgetMonitor {
    pub fn new(state: StateStore) -> Result<Self> {
        Ok(Self {
            state,
            check_interval: Duration::from_secs(10),
        })
    }

    pub fn with_interval(state: StateStore, interval: Duration) -> Self {
        Self {
            state,
            check_interval: interval,
        }
    }

    /// Watch the given agents until every one of them has exited.
    /// Enforces `max_duration_secs` (the only budget dimension observable
    /// from outside the agent today) honoring the budget's `on_exceed`
    /// action: Stop -> SIGKILL, Pause -> SIGSTOP, Warn -> log only.
    pub async fn run(&self, budgets: Vec<(String, Budget, u64)>) {
        loop {
            tokio::time::sleep(self.check_interval).await;

            let mut any_alive = false;

            for (agent_id, budget, started_at) in &budgets {
                let Ok(Some(agent)) = self.state.get_agent(agent_id) else {
                    continue;
                };
                if !self.state.is_agent_alive(agent.pid) {
                    continue;
                }
                any_alive = true;

                let tracker = UsageTracker {
                    started_at: Some(*started_at),
                    ..Default::default()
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
