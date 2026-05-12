use crate::spec::Budget;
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

    pub async fn run(&self, budgets: Vec<(String, Budget, u64)>) {
        loop {
            tokio::time::sleep(self.check_interval).await;

            for (agent_id, budget, started_at) in &budgets {
                if !self.state.is_agent_alive(
                    self.state
                        .get_agent(agent_id)
                        .ok()
                        .flatten()
                        .map(|a| a.pid)
                        .unwrap_or(0),
                ) {
                    continue;
                }

                if let Some(max_duration) = budget.max_duration_secs {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let elapsed = now.saturating_sub(*started_at);

                    if elapsed >= max_duration {
                        tracing::warn!(
                            agent = %agent_id,
                            elapsed_secs = elapsed,
                            limit_secs = max_duration,
                            "Budget duration exceeded — killing agent"
                        );
                        self.kill_agent(agent_id);
                    }
                }
            }
        }
    }

    fn kill_agent(&self, agent_id: &str) {
        if let Ok(Some(agent)) = self.state.get_agent(agent_id) {
            let pid = nix::unistd::Pid::from_raw(agent.pid as i32);
            let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL);
            let _ = self.state.remove_agent(agent_id);
            tracing::info!(agent = %agent_id, pid = agent.pid, "Agent killed by budget monitor");
        }
    }
}
