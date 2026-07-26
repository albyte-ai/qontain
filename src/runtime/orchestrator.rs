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

    /// Build a real AgentSpec from a compose service definition, carrying
    /// through image, entrypoint, volumes, tools, budget, and healthcheck
    /// instead of discarding them.
    pub fn build_agent_spec(name: &str, service: &AgentService) -> AgentSpec {
        let image = service
            .image
            .clone()
            .or_else(|| service.build.clone())
            .unwrap_or_else(|| "scratch".to_string());

        AgentSpec {
            name: name.to_string(),
            version: "1.0".to_string(),
            description: String::new(),
            runtime: RuntimeConfig {
                base: image,
                isolation: IsolationType::Container,
                resources: ResourceLimits::default(),
            },
            model: "none".to_string(),
            tools: service.tools.clone(),
            ports: Vec::new(),
            permissions: Default::default(),
            budget: service.budget.clone(),
            env: Default::default(),
            volumes: service.volumes.clone(),
            entrypoint: service
                .entrypoint
                .clone()
                .unwrap_or_else(|| "/entrypoint.sh".to_string()),
            healthcheck: service.healthcheck.clone(),
        }
    }

    pub async fn up(&self, compose: &ComposeSpec, detach: bool) -> Result<()> {
        self.up_inner(compose, detach, None).await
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
        self.up_inner(compose, detach, Some(cache)).await
    }

    async fn up_inner(
        &self,
        compose: &ComposeSpec,
        detach: bool,
        replay: Option<crate::network::broker::ReplayCache>,
    ) -> Result<()> {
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
        // LLM/API traffic transits. Foreground mode only (like the budget
        // monitor, it lives inside this process).
        let broker = if !mock && !detach {
            Some(Self::start_broker(compose, replay).await?)
        } else {
            None
        };

        let mut budgets: Vec<(String, crate::spec::Budget, u64)> = Vec::new();

        for agent_name in &order {
            let service = &compose.agents[agent_name];
            println!("  Starting {} ...", agent_name);

            let spec = Self::build_agent_spec(agent_name, service);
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
            };

            let agent_id = self.runtime.start_agent(&spec, &config).await?;

            // Register the agent's egress policy, keyed by its container IP
            // so the broker can attribute every request to this agent.
            if let Some((broker, _)) = &broker
                && let Ok(Some(agent_state)) = self.runtime.agent_state(&agent_id)
                && let Some(ip) = agent_state.container_ip
            {
                broker
                    .register(AgentPolicy {
                        agent_name: agent_name.clone(),
                        source_ips: vec![ip],
                        allowed_hosts: service.outbound.clone(),
                        budget: service.budget.clone(),
                        tools_allowed: service.tools.clone(),
                    })
                    .await;
            }

            // Readiness gate: dependents must not start until this agent is
            // actually ready, not merely forked.
            if !mock {
                Self::wait_ready(agent_name, service, &depended_upon).await?;
            }

            if let Some(budget) = &service.budget {
                budgets.push((agent_id, budget.clone(), now_secs()));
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
            if detach {
                println!(
                    "  Warning: budgets declared but enforcement requires foreground mode \
                     (run without --detach); a persistent daemon is on the roadmap"
                );
            } else {
                let monitor = BudgetMonitor::new(crate::state::StateStore::new()?)?;
                tokio::spawn(async move { monitor.run(budgets).await });
                println!("  Budget monitor running");
            }
        }

        if !detach {
            println!("\nAll agents running. Press Ctrl+C to stop.");
            tokio::signal::ctrl_c().await?;
            self.down(compose).await?;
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
        let broker = std::sync::Arc::new(EgressBroker::new(UsageStore::new()?));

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
                })
                .await;
        }

        let (addr, bound) = broker
            .bind(std::net::SocketAddr::from(([0, 0, 0, 0], 0)))
            .await?;
        tokio::spawn(async move {
            if let Err(e) = bound.serve().await {
                tracing::error!(error = %e, "Egress broker exited");
            }
        });
        println!("  Egress broker on :{}", addr.port());
        Ok((broker, addr.port()))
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
            healthcheck::wait_for_healthy(&hc.endpoint, hc.start_period_secs, hc.interval_secs)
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
        let order = compose.startup_order()?;

        for agent_name in order.iter().rev() {
            println!("  Stopping {} ...", agent_name);
            let _ = self.runtime.stop_agent(agent_name, false, 10).await;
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
