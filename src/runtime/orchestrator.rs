use crate::network::broker::{AgentPolicy, EgressBroker};
use crate::runtime::budget_monitor::BudgetMonitor;
use crate::runtime::container::{ContainerRuntime, Runtime, StartConfig};
use crate::runtime::healthcheck;
use crate::spec::agent::{IsolationType, ResourceLimits, RuntimeConfig};
use crate::spec::compose::AgentService;
use crate::spec::{AgentSpec, ComposeSpec};
use crate::state::usage::UsageStore;
use anyhow::Result;
use std::collections::HashSet;

/// How long to wait for a depended-upon agent's port to accept connections
/// when it declares no explicit healthcheck.
const DEFAULT_READY_TIMEOUT_SECS: u64 = 30;

pub struct Orchestrator {
    runtime: ContainerRuntime,
}

impl Orchestrator {
    pub async fn new() -> Result<Self> {
        let runtime = ContainerRuntime::new().await?;
        Ok(Self { runtime })
    }

    /// Build the AgentSpec for a compose service. An `image:` naming a
    /// locally stored agent image (built with `qontain build` or pulled)
    /// starts from that image's spec, with the compose fields applied on
    /// top; anything else is a plain OCI image run with the compose fields.
    pub fn build_agent_spec(name: &str, service: &AgentService) -> Result<AgentSpec> {
        let is_local = |image: &str| {
            crate::runtime::image::agent_image_store()
                .and_then(|store| store.resolve(image))
                .is_ok_and(|found| found.is_some())
        };
        let mut spec = match service.image.as_deref() {
            Some(image) if is_local(image) => AgentSpec::from_image(image)?,
            _ => return Ok(Self::oci_agent_spec(name, service)),
        };
        spec.name = name.to_string();
        if let Some(isolation) = &service.isolation {
            spec.runtime.isolation = isolation.clone();
        }
        if let Some(entrypoint) = &service.entrypoint {
            spec.entrypoint = entrypoint.clone();
        }
        spec.volumes.extend(service.volumes.iter().cloned());
        if !service.tools.is_empty() {
            spec.tools = service.tools.clone();
            spec.permissions.tools_allowed.clear();
        }
        if !service.outbound.is_empty() {
            spec.permissions.network.outbound = service.outbound.clone();
        }
        if service.budget.is_some() {
            spec.budget = service.budget.clone();
        }
        if service.healthcheck.is_some() {
            spec.healthcheck = service.healthcheck.clone();
        }
        Ok(spec)
    }

    fn oci_agent_spec(name: &str, service: &AgentService) -> AgentSpec {
        let image = service
            .image
            .clone()
            .or_else(|| service.build.clone())
            .unwrap_or_else(|| "scratch".to_string());

        let mut spec = AgentSpec {
            name: name.to_string(),
            version: "1.0".to_string(),
            description: String::new(),
            runtime: RuntimeConfig {
                base: image,
                isolation: service
                    .isolation
                    .clone()
                    .unwrap_or(IsolationType::Container),
                resources: ResourceLimits::default(),
            },
            model: "none".to_string(),
            tools: service.tools.clone(),
            ports: Vec::new(),
            permissions: Default::default(),
            budget: service.budget.clone(),
            env: Default::default(),
            volumes: service.volumes.clone(),
            // Empty entrypoint = defer to the image's own CMD/ENTRYPOINT.
            entrypoint: service.entrypoint.clone().unwrap_or_default(),
            workdir: None,
            healthcheck: service.healthcheck.clone(),
        };
        spec.permissions.network.outbound = service.outbound.clone();
        spec
    }

    pub async fn up(&self, compose: &ComposeSpec, detach: bool) -> Result<()> {
        self.launch(compose, None).await?;

        if !detach {
            println!("\nAll agents running. Press Ctrl+C to stop.");
            wait_for_stop_signal().await?;
            self.down(compose).await?;
        }

        Ok(())
    }

    /// Re-run a topology against the recorded responses of a prior run.
    /// No live upstream traffic: the broker serves the flight-recorder
    /// contents in original order.
    pub async fn replay(&self, compose: &ComposeSpec, run_id: &str, detach: bool) -> Result<()> {
        let events = crate::state::events::EventLog::read(run_id)?;
        let cache = crate::network::broker::ReplayCache::from_events(&events);
        println!(
            "  Replaying run {} ({} recorded events)",
            run_id,
            events.len()
        );
        self.launch(compose, Some(cache)).await?;

        if !detach {
            println!("\nAll agents running. Press Ctrl+C to stop.");
            wait_for_stop_signal().await?;
            self.down(compose).await?;
        }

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
    ) -> Result<()> {
        let replay = match replay_run {
            Some(run_id) => {
                let events = crate::state::events::EventLog::read(run_id)?;
                Some(crate::network::broker::ReplayCache::from_events(&events))
            }
            None => None,
        };

        let broker_port = self.launch(compose, replay).await?;

        crate::state::supervisor::write(&crate::state::supervisor::SupervisorState {
            pid: std::process::id(),
            broker_port,
            compose_file: compose_file.to_string(),
            started_at: now_secs(),
            state_file: None,
        })?;
        println!("Supervisor running (pid {})", std::process::id());

        // Stay alive until all agents exit or we're told to stop.
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        loop {
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => {
                    if !self.any_agent_alive(compose).await? {
                        println!("All agents have exited; supervisor exiting");
                        break;
                    }
                }
                _ = sigterm.recv() => {
                    println!("SIGTERM received; stopping agents");
                    break;
                }
                _ = tokio::signal::ctrl_c() => {
                    println!("Interrupted; stopping agents");
                    break;
                }
            }
        }

        let _ = self.down(compose).await;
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

    /// Start the broker, all agents (in dependency order with readiness
    /// gating), and the budget monitor. Returns the broker port, if started.
    async fn launch(
        &self,
        compose: &ComposeSpec,
        replay: Option<crate::network::broker::ReplayCache>,
    ) -> Result<Option<u16>> {
        let order = compose.startup_order()?;
        let mock = mock_mode();

        // Agents that at least one other agent depends on. These must be
        // ready (not merely started) before their dependents launch.
        let depended_upon: HashSet<&str> = compose
            .agents
            .values()
            .flat_map(|s| s.depends_on.iter().map(String::as_str))
            .collect();

        // --- Egress broker: the semantic gateway every agent's outbound
        // LLM/API traffic transits. Lives in this process — the foreground
        // run or the detached supervisor.
        // Budgets are per run: a live run starts every agent from zero.
        // Replay spends nothing, so it leaves recorded usage alone.
        if !mock && replay.is_none() {
            Self::reset_run_budgets(&UsageStore::new()?, &order)?;
        }

        let broker = if !mock {
            Some(Self::start_broker(compose, replay).await?)
        } else {
            None
        };

        // (agent_id for state lookup/signaling, agent_name for usage lookup,
        // budget, started_at). id and name differ (id is the container id).
        let mut budgets: Vec<(String, String, crate::spec::Budget, u64)> = Vec::new();

        for agent_name in &order {
            let service = &compose.agents[agent_name];
            println!("  Starting {} ...", agent_name);

            let spec = Self::build_agent_spec(agent_name, service)?;
            let config = StartConfig {
                name: agent_name.clone(),
                ports: service.ports.clone(),
                env: service
                    .env
                    .iter()
                    .map(|(k, v)| format!("{}={}", k, v))
                    .collect(),
                network: service.networks.first().cloned(),
                detach: true,
                broker_port: broker.as_ref().map(|(_, port)| *port),
                broker: broker
                    .as_ref()
                    .map(|(b, _)| crate::runtime::container::BrokerHandle(b.clone())),
            };

            if let Some((broker, _)) = &broker {
                Self::prepare_agent_broker(broker, agent_name, &spec).await?;
            }

            let agent_id = match self.runtime.start_agent(&spec, &config).await {
                Ok(id) => id,
                Err(e) => {
                    if let Some((broker, _)) = &broker {
                        broker.registration_done();
                    }
                    return Err(e);
                }
            };

            if let Some((broker, _)) = &broker {
                Self::register_agent_policy(
                    broker,
                    self.runtime.agent_state(&agent_id).ok().flatten(),
                    AgentPolicy {
                        agent_name: agent_name.clone(),
                        source_ips: vec![],
                        allowed_hosts: spec.permissions.network.outbound.clone(),
                        budget: spec.budget.clone(),
                        tools_allowed: spec.broker_tools(),
                    },
                )
                .await;
            }

            // Readiness gate: dependents must not start until this agent is
            // actually ready, not merely forked.
            if !mock {
                Self::wait_ready(agent_name, service, &depended_upon).await?;
            }

            if let Some(budget) = &spec.budget {
                budgets.push((agent_id, agent_name.clone(), budget.clone(), now_secs()));
            }

            tracing::info!(
                "Agent '{}' started (ports={:?}, depends_on={:?})",
                agent_name,
                service.ports,
                service.depends_on
            );

            println!("  {} started", agent_name);
        }

        if !budgets.is_empty() {
            Self::spawn_budget_monitor(budgets)?;
            println!("  Budget monitor running");
        }

        Ok(broker.map(|(_, port)| port))
    }

    /// A vsock-only microVM reaches the broker on its own Unix socket, which
    /// must exist before the agent's first request.
    ///
    /// Also tells the broker a registration is coming, so the agent's first
    /// requests wait for `register_agent_policy` instead of being refused.
    pub async fn prepare_agent_broker(
        _broker: &std::sync::Arc<EgressBroker>,
        _agent_name: &str,
        _spec: &AgentSpec,
    ) -> Result<()> {
        _broker.expect_registration();
        #[cfg(krun_any)]
        if _spec.runtime.isolation == IsolationType::MicroVM
            && crate::runtime::microvm::uses_vsock_network()
        {
            let listener = _broker
                .bind_unix(
                    &crate::runtime::microvm::broker_socket(_agent_name),
                    crate::runtime::microvm::attribution_addr(_agent_name),
                )
                .await?;
            tokio::spawn(async move {
                if let Err(e) = listener.serve().await {
                    tracing::error!(error = %e, "Egress broker unix listener exited");
                }
            });
        }
        Ok(())
    }

    /// Register an agent's egress policy, keyed by its sandbox address so the
    /// broker can attribute every request to it.
    pub async fn register_agent_policy(
        broker: &EgressBroker,
        agent_state: Option<crate::state::AgentState>,
        mut policy: AgentPolicy,
    ) {
        if let Some(ip) = agent_state.and_then(|s| s.container_ip) {
            policy.source_ips = vec![ip];
            broker.register(policy).await;
        }
        broker.registration_done();
    }

    /// The broker for a single `qontain run` agent: a flight recorder and
    /// no wires.
    pub async fn start_run_broker() -> Result<(std::sync::Arc<EgressBroker>, u16)> {
        let compose = ComposeSpec {
            version: "1".into(),
            agents: Default::default(),
            networks: Default::default(),
            wires: Vec::new(),
        };
        Self::start_broker(&compose, None).await
    }

    /// Enforce budgets for the given agents in the background.
    pub fn spawn_budget_monitor(
        budgets: Vec<(String, String, crate::spec::Budget, u64)>,
    ) -> Result<()> {
        let monitor = BudgetMonitor::new(crate::state::StateStore::new()?)?;
        tokio::spawn(async move { monitor.run(budgets).await });
        Ok(())
    }

    pub fn now_secs() -> u64 {
        now_secs()
    }

    /// Clear the recorded usage of each agent so a new run starts its
    /// budgets from zero.
    pub fn reset_run_budgets(usage: &UsageStore, agents: &[String]) -> Result<()> {
        for agent in agents {
            usage.reset(agent)?;
        }
        Ok(())
    }

    /// Start the egress broker for a compose run: attach a flight recorder,
    /// optionally enable replay, declare the compose wires, bind, and serve.
    /// Returns the broker handle and its bound port.
    pub async fn start_broker(
        compose: &ComposeSpec,
        replay: Option<crate::network::broker::ReplayCache>,
    ) -> Result<(std::sync::Arc<EgressBroker>, u16)> {
        let broker = std::sync::Arc::new(
            EgressBroker::new(UsageStore::new()?)
                .with_control_token(std::env::var("QONTAIN_CONTROL_TOKEN").ok()),
        );

        // Flight recorder: one event log per run.
        let run_id = format!("run-{}", &uuid::Uuid::new_v4().to_string()[..8]);
        let log = std::sync::Arc::new(crate::state::events::EventLog::create(&run_id)?);
        broker.attach_event_log(log).await;
        println!("  Flight recorder: {}", run_id);

        if let Some(cache) = replay {
            broker.enable_replay(cache).await;
            println!("  REPLAY MODE: serving recorded responses, no live egress");
        }

        // Declared wires become the only allowed agent-to-agent routes.
        for wire in &compose.wires {
            let (from_agent, channel) = wire.source_parts()?;
            let to_addr = compose.agents[&wire.to]
                .ports
                .first()
                .and_then(|p| p.split(':').next())
                .map(|host_port| format!("127.0.0.1:{}", host_port))
                .unwrap_or_else(|| "127.0.0.1:8080".to_string());
            broker
                .add_wire(crate::network::broker::Wire {
                    from_agent: from_agent.to_string(),
                    channel: channel.to_string(),
                    to_agent: wire.to.clone(),
                    to_addr,
                    schema: wire.schema.clone(),
                })
                .await;
        }

        // Loopback, plus the addresses agents' traffic arrives at: the
        // native sandboxes' broker address and the docker bridge. Never a
        // wildcard unless QONTAIN_BROKER_BIND asks for one.
        let bind_ip = broker_bind_ip();
        let (addr, bound) = broker.bind(std::net::SocketAddr::new(bind_ip, 0)).await?;
        let port = addr.port();
        let mut listeners = vec![bound];
        if !bind_ip.is_unspecified() {
            for ip in agent_facing_broker_ips() {
                match broker.bind(std::net::SocketAddr::new(ip, port)).await {
                    Ok((_, bound)) => listeners.push(bound),
                    Err(e) => {
                        tracing::warn!(%ip, error = %e, "Broker not reachable from agents on this address")
                    }
                }
            }
        }
        for listener in listeners {
            tokio::spawn(async move {
                if let Err(e) = listener.serve().await {
                    tracing::error!(error = %e, "Egress broker listener exited");
                }
            });
        }
        println!("  Egress broker on :{port}");
        Ok((broker, port))
    }

    /// Block until an agent is ready to serve its dependents.
    ///
    /// - With an explicit healthcheck: poll the endpoint until healthy or
    ///   `start_period_secs` elapses (start fails on timeout).
    /// - Without one, if any agent depends on this one and it declares
    ///   ports: wait for the first host port to accept TCP connections.
    pub async fn wait_ready(
        name: &str,
        service: &AgentService,
        depended_upon: &HashSet<&str>,
    ) -> Result<()> {
        if let Some(hc) = &service.healthcheck {
            println!("  Waiting for {} to become healthy ...", name);
            let endpoint = health_url(&hc.endpoint, first_host_port(service))?;
            healthcheck::wait_for_healthy(&endpoint, hc.start_period_secs, hc.interval_secs)
                .await?;
        } else if depended_upon.contains(name)
            && let Some(port) = first_host_port(service)
        {
            println!(
                "  Waiting for {} to accept connections on :{} ...",
                name, port
            );
            healthcheck::wait_for_port("127.0.0.1", port, DEFAULT_READY_TIMEOUT_SECS).await?;
        }
        Ok(())
    }

    pub async fn down(&self, compose: &ComposeSpec) -> Result<()> {
        // Use a short per-agent docker stop grace period. Serial teardown
        // with the old 10s grace multiplied by the agent count (3 × 10s =
        // 30s) was long enough to trip the supervisor's own shutdown
        // watchdog and leave a network orphaned. 3s keeps total teardown
        // bounded (agents that ignore SIGTERM are SIGKILLed after 3s each).
        let order = compose.startup_order()?;
        for agent_name in order.iter().rev() {
            println!("  Stopping {} ...", agent_name);
            let _ = self.runtime.stop_agent(agent_name, false, 3).await;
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
            let image = service.image.as_deref().unwrap_or("(local build)");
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

fn broker_bind_ip() -> std::net::IpAddr {
    std::env::var("QONTAIN_BROKER_BIND")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
}

/// Where agents reach the broker: the native sandboxes' broker address
/// (created on first use) and docker0.
fn agent_facing_broker_ips() -> Vec<std::net::IpAddr> {
    let mut ips = Vec::new();
    #[cfg(native_sandbox)]
    match qontain_native::network::ensure_broker_address() {
        Ok(ip) => ips.push(std::net::IpAddr::V4(ip)),
        Err(e) => tracing::warn!(error = %e, "Native agents cannot reach the broker"),
    }
    ips.extend(docker_bridge_ip());
    ips
}

/// IPv4 address of `docker0`, which `host.docker.internal` resolves to.
fn docker_bridge_ip() -> Option<std::net::IpAddr> {
    let output = std::process::Command::new("ip")
        .args(["-4", "-o", "addr", "show", "docker0"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let cidr = text
        .split_whitespace()
        .skip_while(|t| *t != "inet")
        .nth(1)?;
    cidr.split('/').next()?.parse().ok()
}

/// Ctrl+C or SIGTERM: either way the agents' sandboxes must be torn down.
async fn wait_for_stop_signal() -> Result<()> {
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => result?,
        _ = sigterm.recv() => {}
    }
    Ok(())
}

fn mock_mode() -> bool {
    std::env::var("QONTAIN_MOCK_RUNTIME").is_ok_and(|v| v == "1")
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// First declared host port of a service, if any.
fn first_host_port(service: &AgentService) -> Option<u16> {
    service
        .ports
        .first()
        .and_then(|p| p.split(':').next())
        .and_then(|h| h.parse::<u16>().ok())
}

/// A healthcheck endpoint may be a full URL or a path on the agent's first
/// published port, which is where the host reaches it.
pub fn health_url(endpoint: &str, host_port: Option<u16>) -> Result<String> {
    if !endpoint.starts_with('/') {
        return Ok(endpoint.to_string());
    }
    let port = host_port.ok_or_else(|| {
        anyhow::anyhow!(
            "healthcheck endpoint {endpoint} is a path, but the agent publishes no port"
        )
    })?;
    Ok(format!("http://127.0.0.1:{port}{endpoint}"))
}
