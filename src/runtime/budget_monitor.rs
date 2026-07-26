use crate::spec::{Budget, BudgetAction, BudgetViolation, UsageTracker};
use crate::state::StateStore;
use crate::state::usage::UsageStore;
use anyhow::Result;
use std::collections::HashSet;
use std::sync::Mutex;
use std::time::Duration;

pub struct BudgetMonitor {
    state: StateStore,
    usage: UsageStore,
    check_interval: Duration,
    /// Agents already SIGSTOP'd for on_exceed=pause. Tracked so we don't
    /// re-signal a stopped process every tick (which spun the monitor
    /// forever once all agents were paused).
    paused: Mutex<HashSet<String>>,
}

impl BudgetMonitor {
    pub fn new(state: StateStore) -> Result<Self> {
        Ok(Self {
            state,
            usage: UsageStore::new()?,
            check_interval: Duration::from_secs(10),
            paused: Mutex::new(HashSet::new()),
        })
    }

    pub fn with_interval(state: StateStore, interval: Duration) -> Self {
        Self {
            state,
            usage: UsageStore::new().expect("usage store"),
            check_interval: interval,
            paused: Mutex::new(HashSet::new()),
        }
    }

    /// Construct with an explicit usage store (tests / custom setups).
    pub fn with_usage(state: StateStore, usage: UsageStore, interval: Duration) -> Self {
        Self {
            state,
            usage,
            check_interval: interval,
            paused: Mutex::new(HashSet::new()),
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
                // A paused agent is alive but permanently stopped (usage is
                // monotonic); don't count it toward "still working" or the
                // monitor would spin forever once every agent is paused.
                if self.paused.lock().unwrap().contains(agent_id) {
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
        // NEVER signal pid <= 0. kill(0, sig) / kill(-1, sig) target the
        // caller's whole process group (or every process) — an agent with
        // no host pid (e.g. docker, pid 0) must never be able to make the
        // monitor signal itself/the supervisor. Externally-managed agents
        // are enforced by their own manager, not by signals from here.
        if pid == 0 {
            tracing::debug!(agent = %agent_id, "Skipping signal-based enforcement for externally-managed agent");
            return;
        }
        let nix_pid = nix::unistd::Pid::from_raw(pid as i32);
        match action {
            BudgetAction::Warn => {
                tracing::warn!(agent = %agent_id, %violation, "Budget exceeded (warn only)");
            }
            BudgetAction::Pause => {
                // SIGSTOP once. Budget usage (tokens/cost/duration) is
                // monotonic, so a paused agent will never come back under
                // budget on its own — pause is effectively terminal here.
                // Re-sending SIGSTOP every tick was harmless to the agent
                // but kept the monitor spinning on an already-stopped
                // process forever; track paused agents so we stop once.
                let mut paused = self.paused.lock().unwrap();
                if paused.insert(agent_id.to_string()) {
                    tracing::warn!(agent = %agent_id, %violation, "Budget exceeded — pausing agent (SIGSTOP)");
                    let _ = nix::sys::signal::kill(nix_pid, nix::sys::signal::Signal::SIGSTOP);
                }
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
