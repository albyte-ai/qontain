use crate::runtime::AgentControl;
use crate::spec::{Budget, BudgetAction, BudgetViolation, UsageTracker};
use crate::state::StateStore;
use crate::state::usage::UsageStore;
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
                if self.is_paused(&agent.id) {
                    continue;
                }
                match self.control.is_running(&agent.id).await {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(e) => {
                        tracing::warn!(agent = %agent.name, error = %e, "Cannot tell whether the agent runs");
                        any_working = true;
                        continue;
                    }
                }
                any_working = true;
                let recorded = self.usage.get(&agent.name).unwrap_or_default();
                // A period budget's spend limits count the whole period.
                let spend = match agent.budget.period {
                    Some(period) => self
                        .usage
                        .get_period(&agent.name, period)
                        .unwrap_or_default(),
                    None => recorded.clone(),
                };
                let tracker = UsageTracker {
                    tokens_used: spend.total_tokens(),
                    cost_usd: spend.cost_usd,
                    tool_calls: recorded.tool_calls,
                    started_at: Some(agent.started_at),
                };
                if let Some(violation) = tracker.check_budget(&agent.budget) {
                    self.enforce(agent, &violation).await;
                }
            }
            if !any_working {
                tracing::info!("All monitored agents have exited; budget monitor stopping");
                return;
            }
        }
    }

    fn is_paused(&self, id: &str) -> bool {
        self.paused
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(id)
    }

    async fn enforce(&self, agent: &MonitoredAgent, violation: &BudgetViolation) {
        let id = &agent.id;
        match agent.budget.on_exceed {
            BudgetAction::Warn => {
                tracing::warn!(agent = %agent.name, %violation, "Budget exceeded (warn only)");
            }
            BudgetAction::Pause => {
                tracing::warn!(agent = %agent.name, %violation, "Budget exceeded — pausing agent");
                match self.control.pause(id).await {
                    Ok(()) => {
                        self.paused
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(id.clone());
                    }
                    // Fail closed: an agent that cannot be paused is stopped.
                    Err(e) => {
                        tracing::warn!(agent = %agent.name, error = %e, "Cannot pause; stopping instead");
                        self.stop(agent).await;
                    }
                }
            }
            BudgetAction::Stop => {
                tracing::warn!(agent = %agent.name, %violation, "Budget exceeded — stopping agent");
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

/// Run a monitor in the background until its agents are done.
pub fn spawn(monitor: BudgetMonitor, agents: Vec<MonitoredAgent>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move { monitor.run(agents).await })
}

/// Convenience for callers that have no runtime handle (`qontain run`):
/// enforce through a fresh runtime over the default state store.
pub async fn default_control() -> Result<Arc<dyn AgentControl>> {
    Ok(Arc::new(crate::runtime::ContainerRuntime::new().await?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;

    #[derive(Default)]
    struct FakeControl {
        running: Mutex<HashSet<String>>,
        pausable: bool,
        log: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl AgentControl for FakeControl {
        async fn is_running(&self, id: &str) -> Result<bool> {
            Ok(self.running.lock().unwrap().contains(id))
        }
        async fn pause(&self, id: &str) -> Result<()> {
            self.log.lock().unwrap().push(format!("pause {id}"));
            anyhow::ensure!(self.pausable, "cannot pause");
            Ok(())
        }
        async fn stop(&self, id: &str) -> Result<()> {
            self.log.lock().unwrap().push(format!("stop {id}"));
            self.running.lock().unwrap().remove(id);
            Ok(())
        }
    }

    fn over_duration(action: BudgetAction) -> MonitoredAgent {
        MonitoredAgent {
            id: "docker-id".into(),
            name: "worker".into(),
            budget: Budget {
                max_tokens: None,
                max_cost_usd: None,
                max_duration_secs: Some(1),
                max_tool_calls: None,
                max_concurrent_requests: None,
                on_exceed: action,
                ..Default::default()
            },
            started_at: crate::runtime::now_secs() - 100,
        }
    }

    async fn run(control: Arc<FakeControl>, action: BudgetAction) -> Vec<String> {
        control.running.lock().unwrap().insert("docker-id".into());
        let usage_dir = tempfile::tempdir().unwrap();
        let usage = UsageStore::with_path(usage_dir.path().join("u.json")).unwrap();
        let monitor = BudgetMonitor::new(control.clone(), usage, Duration::from_millis(10));
        tokio::time::timeout(
            Duration::from_secs(5),
            monitor.run(vec![over_duration(action)]),
        )
        .await
        .expect("monitor did not finish");
        control.log.lock().unwrap().clone()
    }

    #[tokio::test]
    async fn an_agent_without_a_pid_is_stopped_through_the_runtime() {
        let log = run(Arc::new(FakeControl::default()), BudgetAction::Stop).await;
        assert_eq!(log, ["stop docker-id"]);
    }

    #[tokio::test]
    async fn pause_goes_through_the_runtime_once() {
        let control = Arc::new(FakeControl {
            pausable: true,
            ..Default::default()
        });
        assert_eq!(run(control, BudgetAction::Pause).await, ["pause docker-id"]);
    }

    #[tokio::test]
    async fn an_agent_that_cannot_be_paused_is_stopped() {
        let log = run(Arc::new(FakeControl::default()), BudgetAction::Pause).await;
        assert_eq!(log, ["pause docker-id", "stop docker-id"]);
    }
}
