//! Compose runs: starting a topology's agents in dependency order behind
//! one broker, stopping them, and rolling a failed start back.

use crate::network::broker::wire_auth::WIRE_KEY_ENV;
use crate::network::broker::{ReplayCache, ReplayMode};
use crate::runtime::broker_session::{self, BrokerSession};
use crate::runtime::budget_monitor::{self, BudgetMonitor, MonitoredAgent};
use crate::runtime::signals::StopSignals;
use crate::runtime::{
    AgentInstance, ContainerRuntime, Runtime, RuntimeControl, StartConfig, healthcheck,
};
use crate::spec::compose::AgentService;
use crate::spec::{AgentSpec, ComposeSpec};
use crate::state::usage::UsageStore;
use anyhow::Result;
use std::collections::HashSet;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

/// Grace period per agent on teardown. Teardown is serial, so with a
/// longer one several agents ignoring SIGTERM could outlast the
/// supervisor's shutdown watchdog and leave a network behind.
const STOP_GRACE: Duration = Duration::from_secs(3);

/// How often a detached supervisor checks that its agents are alive, and
/// how many checks in a row may fail before it gives up and tears down.
const SUPERVISE_INTERVAL: Duration = Duration::from_secs(2);
const MAX_FAILED_CHECKS: u32 = 15;

const BUDGET_CHECK_INTERVAL: Duration = Duration::from_secs(10);

pub struct Orchestrator {
    runtime: Arc<dyn Runtime>,
    /// No broker, no readiness gating: for the mock runtime and for tests
    /// that drive a fake one.
    offline: bool,
    /// The usage file a live run resets each agent's record in, once the
    /// agent's name is claimed. `None`: no reset.
    usage: Option<std::path::PathBuf>,
    /// What starts the agents' stdio MCP servers instead of the native
    /// sandbox.
    mcp_launcher: Option<Arc<dyn crate::runtime::mcp_servers::Launcher>>,
}

/// What a launched run holds until it is torn down.
pub struct Launched {
    session: Option<BrokerSession>,
    monitor: Option<tokio::task::JoinHandle<()>>,
}

impl Launched {
    pub fn broker_port(&self) -> Option<u16> {
        self.session.as_ref().map(BrokerSession::port)
    }

    /// Whether a budget monitor enforces the run's budgets.
    pub fn is_monitored(&self) -> bool {
        self.monitor.is_some()
    }

    /// Stop the run's stdio MCP servers, once its agents are stopped.
    pub async fn stop_mcp_servers(&self) {
        if let Some(session) = &self.session {
            session.stop_mcp_servers(None).await;
        }
    }
}

impl Drop for Launched {
    fn drop(&mut self) {
        if let Some(monitor) = self.monitor.take() {
            monitor.abort();
        }
    }
}

/// Agents started so far by a launch, so a failed or interrupted one can
/// be rolled back.
#[derive(Default)]
struct Progress {
    started: Vec<String>,
    in_flight: Option<String>,
}

/// What a supervisor does after checking whether its agents are alive.
#[derive(Debug)]
enum Supervision {
    /// Check again; this many checks in a row have failed, the last one
    /// with `error`.
    Continue {
        failed_checks: u32,
        error: Option<anyhow::Error>,
    },
    AllExited,
    /// Nothing can say the agents are alive (e.g. ~/.qontain was removed),
    /// and staying would run forever.
    GiveUp(anyhow::Error),
}

fn after_check(failed_checks: u32, any_alive: Result<bool>) -> Supervision {
    match any_alive {
        Ok(true) => Supervision::Continue {
            failed_checks: 0,
            error: None,
        },
        Ok(false) => Supervision::AllExited,
        Err(e) if failed_checks + 1 < MAX_FAILED_CHECKS => Supervision::Continue {
            failed_checks: failed_checks + 1,
            error: Some(e),
        },
        Err(e) => Supervision::GiveUp(e),
    }
}

/// Refuse a spec that sets the wire key itself: the spec's variables come
/// after the run's, so its value would replace the key qontain hands out.
/// Compose and image specs cannot carry one today; this keeps it so.
fn refuse_own_wire_key(name: &str, spec: &AgentSpec) -> Result<()> {
    anyhow::ensure!(
        !spec.env.contains_key(WIRE_KEY_ENV),
        "agent {name}: {WIRE_KEY_ENV} is set by qontain, not the spec"
    );
    Ok(())
}

/// Agents that at least one other agent depends on. These must be ready
/// (not merely started) before their dependents launch.
fn depended_upon(compose: &ComposeSpec) -> HashSet<&str> {
    compose
        .agents
        .values()
        .flat_map(|s| s.depends_on.iter().map(String::as_str))
        .collect()
}

/// One row of `qontain compose ps`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusRow {
    pub agent: String,
    pub running: bool,
    pub ports: String,
    pub image: String,
}

/// The status of each of the topology's agents, by whether the runtime
/// lists one of that name as running.
pub fn status_rows(compose: &ComposeSpec, running: &[AgentInstance]) -> Vec<StatusRow> {
    compose
        .agents
        .iter()
        .map(|(name, service)| StatusRow {
            agent: name.clone(),
            running: running.iter().any(|a| a.name == *name),
            ports: service.ports.join(", "),
            image: service.image.clone().unwrap_or_default(),
        })
        .collect()
}

impl Orchestrator {
    pub async fn new() -> Result<Self> {
        let offline = crate::mode::mock_runtime();
        Ok(Self {
            runtime: Arc::new(ContainerRuntime::new().await?),
            offline,
            usage: (!offline).then(UsageStore::default_path).transpose()?,
            mcp_launcher: None,
        })
    }

    /// Drive `runtime` without a broker, readiness checks or budget resets.
    pub fn with_runtime(runtime: Arc<dyn Runtime>) -> Self {
        Self {
            runtime,
            offline: true,
            usage: None,
            mcp_launcher: None,
        }
    }

    /// Start the agents' stdio MCP servers with `launcher` instead of the
    /// native sandbox.
    pub fn with_mcp_launcher(
        mut self,
        launcher: Arc<dyn crate::runtime::mcp_servers::Launcher>,
    ) -> Self {
        self.mcp_launcher = Some(launcher);
        self
    }

    /// Start a broker for each run and gate dependents on readiness, as a
    /// live run does.
    pub fn with_broker(mut self) -> Self {
        self.offline = false;
        self
    }

    /// Reset each started agent's usage in `path`, as a live run does.
    pub fn resetting_usage_in(mut self, path: std::path::PathBuf) -> Self {
        self.usage = Some(path);
        self
    }

    pub async fn up(&self, compose: &ComposeSpec, detach: bool) -> Result<()> {
        self.run_until_stopped(compose, None, detach).await
    }

    /// Re-run a topology against the recorded responses of a prior run.
    /// No live upstream traffic: the broker serves the flight-recorder
    /// contents in original order.
    pub async fn replay(
        &self,
        compose: &ComposeSpec,
        run_id: &str,
        mode: ReplayMode,
        detach: bool,
    ) -> Result<()> {
        let events = crate::state::events::EventLog::read(run_id)?;
        let cache = ReplayCache::from_events(&events, mode);
        println!(
            "  Replaying run {} ({} recorded events, {})",
            run_id,
            events.len(),
            match mode {
                ReplayMode::Strict =>
                    "strict: a request that differs from the recording is refused",
                ReplayMode::Loose => "loose: recorded responses in order",
            }
        );
        self.run_until_stopped(compose, Some(cache), detach).await
    }

    async fn run_until_stopped(
        &self,
        compose: &ComposeSpec,
        replay: Option<ReplayCache>,
        detach: bool,
    ) -> Result<()> {
        let mut signals = StopSignals::register()?;
        let launched = self.launch_until(compose, replay, signals.recv()).await?;
        if !detach {
            println!("\nAll agents running. Press Ctrl+C to stop.");
            signals.recv().await;
            self.down(compose).await?;
            launched.stop_mcp_servers().await;
        }
        drop(launched);
        Ok(())
    }

    /// Run as the background supervisor for a detached compose run: start
    /// everything (broker, flight recorder, agents, budget monitor), write
    /// the supervisor state file, then stay alive until every agent has
    /// exited or SIGTERM arrives. Cleans up agents and state on the way out.
    pub async fn supervise(
        &self,
        compose: &ComposeSpec,
        compose_file: &str,
        replay_run: Option<&str>,
        replay_mode: ReplayMode,
    ) -> Result<()> {
        let mut signals = StopSignals::register()?;
        let replay = match replay_run {
            Some(run_id) => {
                let events = crate::state::events::EventLog::read(run_id)?;
                Some(ReplayCache::from_events(&events, replay_mode))
            }
            None => None,
        };
        let launched = self.launch_until(compose, replay, signals.recv()).await?;

        let written = crate::state::supervisor::write(&crate::state::supervisor::SupervisorState {
            pid: std::process::id(),
            broker_port: launched.broker_port(),
            compose_file: compose_file.to_string(),
            started_at: crate::runtime::now_secs(),
            state_file: None,
        });
        if let Err(e) = written {
            let _ = self.down(compose).await;
            return Err(e);
        }
        println!("Supervisor running (pid {})", std::process::id());

        let mut failed_checks = 0;
        loop {
            tokio::select! {
                _ = tokio::time::sleep(SUPERVISE_INTERVAL) => {
                    match after_check(failed_checks, self.any_agent_alive(compose).await) {
                        Supervision::Continue { failed_checks: failed, error } => {
                            if let Some(e) = error {
                                tracing::warn!(error = %e, "Cannot check agents; still supervising");
                            }
                            failed_checks = failed;
                        }
                        Supervision::AllExited => {
                            println!("All agents have exited; supervisor exiting");
                            break;
                        }
                        Supervision::GiveUp(e) => {
                            eprintln!(
                                "error: cannot check agents for {}s ({e:#}); stopping them",
                                SUPERVISE_INTERVAL.as_secs() * u64::from(MAX_FAILED_CHECKS),
                            );
                            break;
                        }
                    }
                }
                signal = signals.recv() => {
                    println!("{signal} received; stopping agents");
                    break;
                }
            }
        }

        let _ = self.down(compose).await;
        launched.stop_mcp_servers().await;
        drop(launched);
        let _ = crate::state::supervisor::remove(std::path::Path::new(compose_file));
        Ok(())
    }

    async fn any_agent_alive(&self, compose: &ComposeSpec) -> Result<bool> {
        for name in compose.agents.keys() {
            if self.runtime.is_agent_running(name).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Launch, unless `stop` resolves first. Either way a launch that does
    /// not complete stops every agent it started, newest first.
    pub async fn launch_until(
        &self,
        compose: &ComposeSpec,
        replay: Option<ReplayCache>,
        stop: impl Future<Output = &'static str>,
    ) -> Result<Launched> {
        let mut progress = Progress::default();
        let result = tokio::select! {
            result = self.launch(compose, replay, &mut progress) => result,
            signal = stop => Err(anyhow::anyhow!("{signal} received during startup")),
        };
        match result {
            Ok(launched) => Ok(launched),
            Err(e) => {
                self.roll_back(progress).await;
                Err(e)
            }
        }
    }

    /// Stop what a launch started: the agent being started, by name and at
    /// once, then the started ones newest first.
    async fn roll_back(&self, progress: Progress) {
        if let Some(name) = &progress.in_flight {
            println!("  Stopping {name} ...");
            let _ = self.runtime.stop_agent(name, true, 0).await;
        }
        for id in progress.started.iter().rev() {
            println!("  Stopping {id} ...");
            if let Err(e) = self
                .runtime
                .stop_agent(id, false, STOP_GRACE.as_secs())
                .await
            {
                tracing::warn!(agent = %id, error = %e, "Rollback could not stop agent");
            }
        }
    }

    /// Every agent's spec, in dependency order, each checked before
    /// anything is started for any of them.
    fn checked_specs(&self, compose: &ComposeSpec) -> Result<Vec<(String, AgentSpec)>> {
        let order = compose.startup_order()?;
        broker_session::wire_targets(compose)?;
        order
            .into_iter()
            .map(|name| {
                let spec = compose.agents[&name].to_agent_spec(&name)?;
                refuse_own_wire_key(&name, &spec)?;
                super::preflight(&spec).map_err(|e| e.context(format!("agent {name}")))?;
                Ok((name, spec))
            })
            .collect()
    }

    /// Start the broker, all agents (in dependency order with readiness
    /// gating), and the budget monitor.
    async fn launch(
        &self,
        compose: &ComposeSpec,
        replay: Option<ReplayCache>,
        progress: &mut Progress,
    ) -> Result<Launched> {
        let specs = self.checked_specs(compose)?;
        let depended_upon = depended_upon(compose);

        // Budgets are per run: a live run starts every agent from zero.
        // Replay spends nothing, so it leaves recorded usage alone.
        let reset_usage = self.usage.clone().filter(|_| replay.is_none());
        let session = if self.offline {
            None
        } else {
            let session = BrokerSession::start(compose, replay).await?;
            Some(match &self.mcp_launcher {
                Some(launcher) => session.with_mcp_launcher(launcher.clone()),
                None => session,
            })
        };

        let mut monitored = Vec::new();
        for (name, spec) in &specs {
            let service = &compose.agents[name];
            let agent = Agent {
                name,
                service,
                spec,
            };
            let id = self
                .start_one(&agent, session.as_ref(), reset_usage.clone(), progress)
                .await?;
            if !self.offline {
                healthcheck::wait_ready(name, service, &depended_upon).await?;
            }
            if let Some(budget) = &spec.budget {
                monitored.push(MonitoredAgent {
                    id,
                    name: name.clone(),
                    budget: budget.clone(),
                    started_at: crate::runtime::now_secs(),
                });
            }
            tracing::info!(
                "Agent '{}' started (ports={:?}, depends_on={:?})",
                name,
                service.ports,
                service.depends_on
            );
            println!("  {name} started");
        }

        let monitor = if monitored.is_empty() {
            None
        } else {
            let monitor = BudgetMonitor::new(
                Arc::new(RuntimeControl(self.runtime.clone())),
                UsageStore::new()?,
                BUDGET_CHECK_INTERVAL,
            );
            println!("  Budget monitor running");
            Some(budget_monitor::spawn(monitor, monitored))
        };
        Ok(Launched { session, monitor })
    }

    /// Start one agent and register its policy with the broker. Returns
    /// its runtime id.
    async fn start_one(
        &self,
        agent: &Agent<'_>,
        session: Option<&BrokerSession>,
        reset_usage: Option<std::path::PathBuf>,
        progress: &mut Progress,
    ) -> Result<String> {
        let name = agent.name;
        println!("  Starting {name} ...");
        let mut config = StartConfig {
            name: name.to_string(),
            ports: agent.service.ports.clone(),
            env: agent
                .service
                .env
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect(),
            network: None,
            broker: session.map(BrokerSession::handle),
            reset_usage,
        };
        config
            .env
            .extend(session.and_then(|s| s.wire_key_env(name)));

        // Built before the start, so an unreadable credential fails it.
        let mut policy = session
            .map(|s| s.agent_policy(name, agent.spec, &config.env))
            .transpose()?;
        if let (Some(session), Some(policy)) = (session, policy.as_mut()) {
            session.start_mcp_servers(name, agent.spec, policy).await?;
        }
        // Held until the policy is registered; a failed start drops it and
        // ends the broker's wait for this agent.
        let registration = session.map(BrokerSession::expect_agent);
        progress.in_flight = Some(name.to_string());
        let started = self.runtime.start_agent(agent.spec, &config).await;
        progress.in_flight = None;
        let id = match started {
            Ok(id) => id,
            Err(e) => {
                if let Some(session) = session {
                    session.stop_mcp_servers(Some(name)).await;
                }
                return Err(e.context(format!("cannot start agent {name}")));
            }
        };
        progress.started.push(id.clone());

        if let (Some(session), Some(policy)) = (session, policy) {
            broker_session::register_agent_policy(
                session.broker(),
                self.runtime.agent_state(&id).ok().flatten(),
                policy,
            )
            .await
            .map_err(|e| e.context(format!("cannot register agent {name} with the broker")))?;
        }
        drop(registration);
        Ok(id)
    }

    /// Enforce budgets for agents started outside a compose run (`qontain
    /// run`), through a runtime over the default state store.
    pub async fn spawn_budget_monitor(agents: Vec<MonitoredAgent>) -> Result<()> {
        let monitor = BudgetMonitor::new(
            budget_monitor::default_control().await?,
            UsageStore::new()?,
            BUDGET_CHECK_INTERVAL,
        );
        budget_monitor::spawn(monitor, agents);
        Ok(())
    }

    pub async fn down(&self, compose: &ComposeSpec) -> Result<()> {
        let order = compose.startup_order()?;
        for agent_name in order.iter().rev() {
            println!("  Stopping {agent_name} ...");
            let _ = self
                .runtime
                .stop_agent(agent_name, false, STOP_GRACE.as_secs())
                .await;
            tracing::info!(agent = %agent_name, "Agent stopped");
        }
        Ok(())
    }

    pub async fn status(&self, compose: &ComposeSpec) -> Result<()> {
        let running = self.runtime.list_agents(false).await?;
        println!(
            "{:<20} {:<10} {:<15} {:<20}",
            "AGENT", "STATUS", "PORTS", "IMAGE"
        );
        for row in status_rows(compose, &running) {
            let status = if row.running { "running" } else { "stopped" };
            println!(
                "{:<20} {:<10} {:<15} {:<20}",
                row.agent, status, row.ports, row.image
            );
        }
        Ok(())
    }
}

/// An agent of the topology being started.
struct Agent<'a> {
    name: &'a str,
    service: &'a AgentService,
    spec: &'a AgentSpec,
}

#[cfg(test)]
mod tests;
