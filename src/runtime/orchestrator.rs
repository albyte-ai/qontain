use crate::network::broker::wire_auth::WIRE_KEY_ENV;
use crate::network::broker::{ReplayCache, ReplayMode};
use crate::runtime::broker_session::{self, BrokerSession};
use crate::runtime::budget_monitor::{self, BudgetMonitor, MonitoredAgent};
use crate::runtime::signals::StopSignals;
use crate::runtime::{ContainerRuntime, Runtime, RuntimeControl, StartConfig, healthcheck};
use crate::spec::ComposeSpec;
use crate::state::usage::UsageStore;
use anyhow::Result;
use std::collections::HashSet;
use std::future::Future;
use std::sync::Arc;

/// Grace period per agent on teardown. Teardown is serial, so with a
/// longer one several agents ignoring SIGTERM could outlast the
/// supervisor's shutdown watchdog and leave a network behind.
const STOP_GRACE_SECS: u64 = 3;

pub struct Orchestrator {
    runtime: Arc<dyn Runtime>,
    /// No broker, no readiness gating: for the mock runtime and for tests
    /// that drive a fake one.
    offline: bool,
    /// The usage file a live run resets each agent's record in, once the
    /// agent's name is claimed. `None`: no reset.
    usage: Option<std::path::PathBuf>,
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

impl Orchestrator {
    pub async fn new() -> Result<Self> {
        let offline = crate::mode::mock_runtime();
        Ok(Self {
            runtime: Arc::new(ContainerRuntime::new().await?),
            offline,
            usage: (!offline).then(UsageStore::default_path).transpose()?,
        })
    }

    /// Drive `runtime` without a broker, readiness checks or budget resets.
    pub fn with_runtime(runtime: Arc<dyn Runtime>) -> Self {
        Self {
            runtime,
            offline: true,
            usage: None,
        }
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
                    match self.any_agent_alive(compose).await {
                        Ok(true) => failed_checks = 0,
                        Ok(false) => {
                            println!("All agents have exited; supervisor exiting");
                            break;
                        }
                        Err(e) if failed_checks + 1 < MAX_FAILED_CHECKS => {
                            failed_checks += 1;
                            tracing::warn!(error = %e, "Cannot check agents; still supervising");
                        }
                        // E.g. ~/.qontain was removed: nothing can say the
                        // agents are alive, and staying would run forever.
                        Err(e) => {
                            eprintln!(
                                "error: cannot check agents for {}s ({e:#}); stopping them",
                                SUPERVISE_INTERVAL.as_secs() * u64::from(MAX_FAILED_CHECKS)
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

    async fn roll_back(&self, progress: Progress) {
        if let Some(name) = &progress.in_flight {
            println!("  Stopping {name} ...");
            let _ = self.runtime.stop_agent(name, true, 0).await;
        }
        for id in progress.started.iter().rev() {
            println!("  Stopping {id} ...");
            if let Err(e) = self.runtime.stop_agent(id, false, STOP_GRACE_SECS).await {
                tracing::warn!(agent = %id, error = %e, "Rollback could not stop agent");
            }
        }
    }

    /// Start the broker, all agents (in dependency order with readiness
    /// gating), and the budget monitor.
    async fn launch(
        &self,
        compose: &ComposeSpec,
        replay: Option<ReplayCache>,
        progress: &mut Progress,
    ) -> Result<Launched> {
        let order = compose.startup_order()?;
        broker_session::wire_targets(compose)?;
        for agent_name in &order {
            let spec = compose.agents[agent_name].to_agent_spec(agent_name)?;
            super::preflight(&spec).map_err(|e| e.context(format!("agent {agent_name}")))?;
        }

        // Agents that at least one other agent depends on. These must be
        // ready (not merely started) before their dependents launch.
        let depended_upon: HashSet<&str> = compose
            .agents
            .values()
            .flat_map(|s| s.depends_on.iter().map(String::as_str))
            .collect();

        // Budgets are per run: a live run starts every agent from zero.
        // Replay spends nothing, so it leaves recorded usage alone.
        let reset_usage = self.usage.clone().filter(|_| replay.is_none());
        let session = if self.offline {
            None
        } else {
            Some(BrokerSession::start(compose, replay).await?)
        };

        let mut monitored = Vec::new();
        for agent_name in &order {
            let service = &compose.agents[agent_name];
            println!("  Starting {agent_name} ...");

            let spec = service.to_agent_spec(agent_name)?;
            if spec.env.contains_key(WIRE_KEY_ENV) {
                anyhow::bail!("agent {agent_name}: {WIRE_KEY_ENV} is set by qontain, not the spec");
            }
            let mut config = StartConfig {
                name: agent_name.clone(),
                ports: service.ports.clone(),
                env: service
                    .env
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect(),
                network: None,
                broker: session.as_ref().map(BrokerSession::handle),
                reset_usage: reset_usage.clone(),
            };
            config
                .env
                .extend(session.as_ref().and_then(|s| s.wire_key_env(agent_name)));

            // Built before the start, so an unreadable credential fails it.
            let policy = session
                .as_ref()
                .map(|s| s.agent_policy(agent_name, &spec, &config.env))
                .transpose()?;
            // Held until the policy is registered; a failed start drops it
            // and ends the broker's wait for this agent.
            let registration = session.as_ref().map(BrokerSession::expect_agent);
            progress.in_flight = Some(agent_name.clone());
            let started = self.runtime.start_agent(&spec, &config).await;
            progress.in_flight = None;
            let agent_id =
                started.map_err(|e| e.context(format!("cannot start agent {agent_name}")))?;
            progress.started.push(agent_id.clone());

            if let (Some(session), Some(policy)) = (&session, policy) {
                broker_session::register_agent_policy(
                    session.broker(),
                    self.runtime.agent_state(&agent_id).ok().flatten(),
                    policy,
                )
                .await
                .map_err(|e| {
                    e.context(format!(
                        "cannot register agent {agent_name} with the broker"
                    ))
                })?;
            }
            drop(registration);

            if !self.offline {
                healthcheck::wait_ready(agent_name, service, &depended_upon).await?;
            }

            if let Some(budget) = &spec.budget {
                monitored.push(MonitoredAgent {
                    id: agent_id,
                    name: agent_name.clone(),
                    budget: budget.clone(),
                    started_at: crate::runtime::now_secs(),
                });
            }

            tracing::info!(
                "Agent '{}' started (ports={:?}, depends_on={:?})",
                agent_name,
                service.ports,
                service.depends_on
            );
            println!("  {agent_name} started");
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
                .stop_agent(agent_name, false, STOP_GRACE_SECS)
                .await;
            tracing::info!(agent = %agent_name, "Agent stopped");
        }
        Ok(())
    }

    pub async fn status(&self, compose: &ComposeSpec) -> Result<()> {
        println!(
            "{:<20} {:<10} {:<15} {:<20}",
            "AGENT", "STATUS", "PORTS", "IMAGE"
        );

        let running = self.runtime.list_agents(false).await?;

        for (name, service) in &compose.agents {
            let image = service.image.as_deref().unwrap_or_default();
            let ports = service.ports.join(", ");
            let status = if running.iter().any(|a| a.name == *name) {
                "running"
            } else {
                "stopped"
            };
            println!("{:<20} {:<10} {:<15} {:<20}", name, status, ports, image);
        }

        Ok(())
    }
}

/// How often a detached supervisor checks that its agents are alive, and
/// how many checks in a row may fail before it gives up and tears down.
const SUPERVISE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);
const MAX_FAILED_CHECKS: u32 = 15;

const BUDGET_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);
