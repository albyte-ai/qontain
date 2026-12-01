//! The egress broker for one run: started, bound where agents reach it,
//! and shut down with the session.

use crate::network::broker::wire_auth::WIRE_KEY_ENV;
use crate::network::broker::{
    AgentPolicy, Credential, EgressBroker, McpServer, RegistrationGuard, ReplayCache, Wire, WireKey,
};
use crate::runtime::mcp_servers::{self, Launcher, McpServers};
use crate::runtime::{AbortOnDrop, BrokerHandle};
use crate::spec::credentials::{credential_env_conflicts, resolve_credentials};
use crate::spec::{AgentSpec, ComposeSpec};
use crate::state::usage::UsageStore;
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// The token agents must present to the broker; unset or empty for none.
const BROKER_TOKEN_ENV: &str = "QONTAIN_BROKER_TOKEN";
/// The address the broker listens on instead of loopback.
const BROKER_BIND_ENV: &str = "QONTAIN_BROKER_BIND";
/// The token the breaker control endpoint requires.
const CONTROL_TOKEN_ENV: &str = "QONTAIN_CONTROL_TOKEN";
/// `1`: the metrics endpoint requires the broker token too.
const METRICS_AUTH_ENV: &str = "QONTAIN_METRICS_AUTH";

/// A run's flight recorder is `run-` and this many hex digits.
const RUN_ID_PREFIX: &str = "run-";
const RUN_ID_DIGITS: usize = 8;

/// The docker bridge, where `host.docker.internal` resolves.
const DOCKER_BRIDGE: &str = "docker0";

/// How often the aggregate spend is summed. Admission enforces the ceiling
/// on estimates; this catches metered usage beyond them, and spend other
/// processes recorded.
pub const BREAKER_POLL: std::time::Duration = std::time::Duration::from_secs(2);

/// A running broker. Its listeners stop when the session is dropped.
pub struct BrokerSession {
    broker: Arc<EgressBroker>,
    port: u16,
    /// QONTAIN_BROKER_TOKEN, which the session's agents are given.
    token: Option<String>,
    /// Replay answers from a recording, so no upstream credential is used.
    replay: bool,
    /// The flight recorder's run id.
    run_id: String,
    /// The key each wire destination verifies its deliveries with.
    wire_keys: HashMap<String, WireKey>,
    /// The stdio MCP servers started for the session's agents, stopped
    /// with it.
    mcp: McpServers,
    _listeners: Vec<AbortOnDrop>,
}

impl BrokerSession {
    /// Start the broker for a compose run: attach a flight recorder,
    /// optionally enable replay, declare the compose wires, bind, and serve.
    pub async fn start(compose: &ComposeSpec, replay: Option<ReplayCache>) -> Result<Self> {
        let wires = wire_targets(compose)?;
        let replaying = replay.is_some();
        // Read every agent's credentials before anything starts, so a
        // missing secret fails the run instead of a later agent's start.
        if !replaying {
            for (name, service) in &compose.agents {
                resolve_credentials(&service.credentials)
                    .with_context(|| format!("agent {name}"))?;
                for (server, spec) in &service.mcp {
                    McpServer::from_spec(server, spec).with_context(|| format!("agent {name}"))?;
                }
                mcp_servers::check_secrets(name, &service.mcp)?;
            }
        }
        crate::network::broker::extra_roots()?;
        let token = broker_token(std::env::var(BROKER_TOKEN_ENV).ok());
        let bind_ip = broker_bind_ip(std::env::var(BROKER_BIND_ENV).ok())?;
        check_bind(bind_ip, token.is_some())?;
        let broker = Arc::new(configured_broker(compose, replay, token.clone())?);

        let run_id = run_id();
        let log = Arc::new(crate::state::events::EventLog::create(&run_id)?);
        broker.attach_event_log(log).await;
        println!("  Flight recorder: {run_id}");

        let wire_keys: HashMap<String, WireKey> = wires
            .iter()
            .map(|w| (w.to_agent.clone(), w.key.clone()))
            .collect();
        for wire in wires {
            broker.try_add_wire(wire).await?;
        }

        let (port, mut listeners) = serve(&broker, bind_ip).await?;
        println!("  Egress broker on :{port}");
        if token.is_some() {
            println!("  Broker auth: on (agents get {BROKER_TOKEN_ENV})");
        }
        if let Some(ceiling) = compose.max_total_cost_usd {
            let agents: Vec<String> = compose.agents.keys().cloned().collect();
            listeners.push(AbortOnDrop(tokio::spawn(watch_cost_ceiling(
                UsageStore::new()?,
                agents,
                ceiling,
                broker.breaker(),
            ))));
            println!("  Aggregate cost breaker: ${ceiling:.2}");
        }
        Ok(Self {
            broker,
            port,
            token,
            replay: replaying,
            run_id,
            wire_keys,
            mcp: McpServers::new(mcp_servers::default_launcher()),
            _listeners: listeners,
        })
    }

    /// This session, starting stdio MCP servers with `launcher` instead of
    /// the native sandbox.
    pub fn with_mcp_launcher(mut self, launcher: Arc<dyn Launcher>) -> Self {
        self.mcp = McpServers::new(launcher);
        self
    }

    /// Start agent `name`'s stdio MCP servers, each as its own principal,
    /// and point its `policy` at them. Call before the agent starts, so it
    /// never reaches a server that is not up yet. Replay starts none: it
    /// answers from the recording.
    pub async fn start_mcp_servers(
        &self,
        name: &str,
        spec: &AgentSpec,
        policy: &mut AgentPolicy,
    ) -> Result<()> {
        if self.replay {
            return Ok(());
        }
        self.mcp.start(&self.handle(), name, spec, policy).await
    }

    /// Stop the stdio MCP servers of agent `name`, or of every agent.
    pub async fn stop_mcp_servers(&self, name: Option<&str>) {
        self.mcp.stop(&self.broker, name).await;
    }

    /// The broker for a single `qontain run` agent: a flight recorder and
    /// no wires.
    pub async fn start_for_run() -> Result<Self> {
        let compose = ComposeSpec {
            version: "1".into(),
            agents: Default::default(),
            networks: Default::default(),
            wires: Vec::new(),
            max_total_cost_usd: None,
            prices: Default::default(),
        };
        Self::start(&compose, None).await
    }

    /// The `QONTAIN_WIRE_KEY=...` entry for an agent wires deliver to. Only
    /// that agent may be given it: it lets its holder forge deliveries.
    pub fn wire_key_env(&self, agent: &str) -> Option<String> {
        self.wire_keys
            .get(agent)
            .map(|key| format!("{WIRE_KEY_ENV}={}", key.expose()))
    }

    pub fn broker(&self) -> &Arc<EgressBroker> {
        &self.broker
    }

    /// The run id the flight recorder records this session under.
    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn handle(&self) -> BrokerHandle {
        BrokerHandle {
            broker: self.broker.clone(),
            port: self.port,
            token: self.token.clone(),
        }
    }

    /// Tell the broker an agent's policy is coming, so its first requests
    /// wait for `register_agent_policy` instead of being refused. Take it
    /// right before starting the agent and drop it once the policy is
    /// registered; dropping it early (a failed start) ends the wait.
    pub fn expect_agent(&self) -> RegistrationGuard {
        self.broker.expect_registration()
    }

    /// The policy to register for an agent of this session; see
    /// [`agent_policy`]. Replay reads no credentials.
    pub fn agent_policy(
        &self,
        name: &str,
        spec: &AgentSpec,
        run_env: &[String],
    ) -> Result<AgentPolicy> {
        if self.replay {
            let mut spec = spec.clone();
            spec.permissions.network.credentials.clear();
            for server in spec.permissions.mcp.values_mut() {
                server.credential = None;
            }
            return agent_policy(name, &spec, run_env);
        }
        agent_policy(name, spec, run_env)
    }
}

/// A fresh flight-recorder id for a run.
fn run_id() -> String {
    let id = uuid::Uuid::new_v4().simple().to_string();
    format!("{RUN_ID_PREFIX}{}", &id[..RUN_ID_DIGITS])
}

/// The broker a compose run gets: its token, prices and aggregate cost
/// ceiling, and replay when asked for.
fn configured_broker(
    compose: &ComposeSpec,
    replay: Option<ReplayCache>,
    token: Option<String>,
) -> Result<EgressBroker> {
    let mut broker = EgressBroker::new(UsageStore::new()?)
        .with_auth_token(token)
        .with_control_token(std::env::var(CONTROL_TOKEN_ENV).ok())
        .with_metrics_auth(std::env::var(METRICS_AUTH_ENV).is_ok_and(|v| v == "1"))
        .with_prices(crate::network::provider::prices::Prices::load_default(
            &compose.prices,
        )?);
    if let Some(ceiling) = compose.max_total_cost_usd {
        broker = broker.with_cost_ceiling(compose.agents.keys().cloned(), ceiling);
    }
    if let Some(cache) = replay {
        broker = broker.with_replay(cache);
        println!("  REPLAY MODE: serving recorded responses, no live egress");
    }
    Ok(broker)
}

/// Bind the broker on `bind_ip` and, unless that is a wildcard, on the same
/// port at every address agents' traffic arrives at; serve each listener
/// until the returned handles are dropped. Returns the port.
async fn serve(broker: &EgressBroker, bind_ip: IpAddr) -> Result<(u16, Vec<AbortOnDrop>)> {
    let (addr, bound) = broker.bind(SocketAddr::new(bind_ip, 0)).await?;
    let port = addr.port();
    let mut listeners = vec![bound];
    if !bind_ip.is_unspecified() {
        for ip in agent_facing_broker_ips().await {
            match broker.bind(SocketAddr::new(ip, port)).await {
                Ok((_, bound)) => listeners.push(bound),
                Err(e) => {
                    tracing::warn!(%ip, error = %e, "Broker not reachable from agents on this address")
                }
            }
        }
    }
    let served = listeners
        .into_iter()
        .map(|listener| {
            AbortOnDrop(tokio::spawn(async move {
                if let Err(e) = listener.serve().await {
                    tracing::error!(error = %e, "Egress broker listener exited");
                }
            }))
        })
        .collect();
    Ok((port, served))
}

/// The broker policy for agent `name` running `spec`: its allowlist,
/// budget, tools and unmetered allowances, and its credentials with their
/// secrets read now from qontain's environment or files. Fails, naming the
/// host and the source, if a secret cannot be read.
///
/// `run_env` is the agent's `KEY=VALUE` environment from the invocation
/// (`run -e`, compose `env:`): naming a credential's variable there (or in
/// the spec's `env`) would hand the agent the very secret the broker holds
/// for it, so that is warned about.
pub fn agent_policy(name: &str, spec: &AgentSpec, run_env: &[String]) -> Result<AgentPolicy> {
    let network = &spec.permissions.network;
    let env_names = run_env
        .iter()
        .map(|e| e.split_once('=').map_or(e.as_str(), |(k, _)| k))
        .chain(spec.env.keys().map(String::as_str));
    let env_names: Vec<&str> = env_names.collect();
    for var in mcp_servers::secret_env_conflicts(&spec.permissions.mcp, env_names.iter().copied()) {
        let message = format!(
            "agent {name} is given {var} in its environment, which also holds a secret of one of \
             its stdio MCP servers: the agent can read it. Drop it from -e / env:"
        );
        tracing::warn!("{message}");
        eprintln!("warning: {message}");
    }
    for var in credential_env_conflicts(&network.credentials, env_names) {
        let message = format!(
            "agent {name} is given {var} in its environment, which also holds a credential the \
             broker injects for it: the agent can read that secret. Drop it from -e / env:"
        );
        tracing::warn!("{message}");
        eprintln!("warning: {message}");
    }
    let credentials = resolve_credentials(&network.credentials)
        .with_context(|| format!("agent {name}"))?
        .iter()
        .map(Credential::from_resolved)
        .collect::<Result<Vec<_>>>()?;
    let mcp = spec
        .permissions
        .mcp
        .iter()
        .map(|(server, mcp)| McpServer::from_spec(server, mcp))
        .collect::<Result<Vec<_>>>()
        .with_context(|| format!("agent {name}"))?;
    let (allowed_hosts, outbound_rules) = crate::spec::outbound::split(&network.outbound);
    Ok(AgentPolicy {
        agent_name: name.to_string(),
        source_ips: vec![],
        allowed_hosts,
        outbound_rules,
        budget: spec.budget.clone(),
        tools_allowed: spec.broker_tools(),
        credentials,
        unmetered: network.unmetered.clone(),
        record: spec.record,
        mcp,
    })
}

/// Register an agent's egress policy, keyed by its sandbox address so the
/// broker can attribute every request to it. The wait `expect_agent` began
/// ends when its guard is dropped, after this.
///
/// Fails if another agent already holds the address: its requests would
/// otherwise be attributed (and budgeted) to the wrong agent.
pub async fn register_agent_policy(
    broker: &EgressBroker,
    agent_state: Option<crate::state::AgentState>,
    mut policy: AgentPolicy,
) -> Result<()> {
    if let Some(ip) = agent_state.and_then(|s| s.container_ip) {
        policy.source_ips = vec![ip];
        broker.try_register(policy).await?;
    }
    Ok(())
}

/// The compose wires as broker routes. A wire goes to the first port its
/// target publishes on the host, so a target that publishes none is an
/// error, not a guess. Every wire to one agent is signed with the same
/// fresh key.
pub fn wire_targets(compose: &ComposeSpec) -> Result<Vec<Wire>> {
    let mut keys: HashMap<&str, WireKey> = HashMap::new();
    compose
        .wires
        .iter()
        .map(|wire| {
            let (from_agent, channel) = wire.source_parts()?;
            let target = compose
                .agents
                .get(&wire.to)
                .with_context(|| format!("wire {} goes to unknown agent {}", wire.from, wire.to))?;
            let port = crate::runtime::healthcheck::first_host_port(target)
                .with_context(|| format!("wire {} -> {}", wire.from, wire.to))?
                .with_context(|| {
                    format!(
                        "wire {} -> {}: agent {} publishes no port to deliver to; add a \
                         `ports:` mapping to it",
                        wire.from, wire.to, wire.to
                    )
                })?;
            let key = match keys.get(wire.to.as_str()) {
                Some(key) => key.clone(),
                None => {
                    let key = WireKey::generate()?;
                    keys.insert(&wire.to, key.clone());
                    key
                }
            };
            Ok(Wire {
                from_agent: from_agent.to_string(),
                channel: channel.to_string(),
                to_agent: wire.to.clone(),
                to_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port).to_string(),
                schema: wire.schema.clone(),
                key,
            })
        })
        .collect()
}

/// The broker token from QONTAIN_BROKER_TOKEN's value, unless unset or
/// empty.
fn broker_token(value: Option<String>) -> Option<String> {
    value.filter(|t| !t.is_empty())
}

/// The address from QONTAIN_BROKER_BIND's value; loopback when unset.
fn broker_bind_ip(value: Option<String>) -> Result<IpAddr> {
    match value {
        Some(v) => v
            .parse()
            .with_context(|| format!("{BROKER_BIND_ENV} {v:?} is not an IP address")),
        None => Ok(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    }
}

/// A QONTAIN_BROKER_BIND other than loopback exposes the broker, its tool
/// and channel routes and its breaker control endpoint to the network:
/// that needs a token, as for `qontain broker --bind`.
pub fn check_bind(ip: IpAddr, auth_on: bool) -> Result<()> {
    if ip.is_loopback() || auth_on {
        return Ok(());
    }
    anyhow::bail!(
        "refusing to bind the broker on {ip} ({BROKER_BIND_ENV}) without authentication: \
         set {BROKER_TOKEN_ENV}, or unset {BROKER_BIND_ENV} to listen on loopback and the \
         agents' internal addresses only"
    )
}

/// Sum metered cost across `agents` and trip `breaker` if it is at or over
/// `ceiling`. Returns whether the total is over the ceiling. Runs on every
/// poll, so a breaker reset while spend is still over the ceiling trips
/// again.
pub fn check_and_trip_breaker(
    usage: &UsageStore,
    agents: &[String],
    ceiling: f64,
    breaker: &AtomicBool,
) -> bool {
    let total: f64 = agents
        .iter()
        .map(|a| usage.get(a).map(|u| u.cost_usd).unwrap_or(0.0))
        .sum();
    if total < ceiling {
        return false;
    }
    if !breaker.swap(true, Ordering::Relaxed) {
        tracing::error!(
            total_cost_usd = total,
            ceiling,
            "Aggregate cost ceiling exceeded: circuit breaker tripped, all egress halted"
        );
    }
    true
}

/// Check the aggregate spend of `agents` against `ceiling` every
/// [`BREAKER_POLL`], forever.
pub async fn watch_cost_ceiling(
    usage: UsageStore,
    agents: Vec<String>,
    ceiling: f64,
    breaker: Arc<AtomicBool>,
) {
    loop {
        tokio::time::sleep(BREAKER_POLL).await;
        check_and_trip_breaker(&usage, &agents, ceiling, &breaker);
    }
}

/// Where agents reach the broker: the native sandboxes' broker address
/// (created on first use) and docker0.
async fn agent_facing_broker_ips() -> Vec<IpAddr> {
    tokio::task::spawn_blocking(|| {
        let mut ips = Vec::new();
        #[cfg(native_sandbox)]
        match qontain_native::network::ensure_broker_address() {
            Ok(ip) => ips.push(IpAddr::V4(ip)),
            Err(e) => tracing::warn!(error = %e, "Native agents cannot reach the broker"),
        }
        ips.extend(docker_bridge_ip());
        ips
    })
    .await
    .unwrap_or_default()
}

/// IPv4 address of `docker0`, which `host.docker.internal` resolves to.
/// Blocking: runs `ip`.
fn docker_bridge_ip() -> Option<IpAddr> {
    let output = std::process::Command::new("ip")
        .args(["-4", "-o", "addr", "show", DOCKER_BRIDGE])
        .output()
        .ok()?;
    first_inet_address(&String::from_utf8_lossy(&output.stdout))
}

/// The address of the first `inet <address>/<prefix>` in `ip -o addr`
/// output.
fn first_inet_address(ip_output: &str) -> Option<IpAddr> {
    let cidr = ip_output
        .split_whitespace()
        .skip_while(|t| *t != "inet")
        .nth(1)?;
    cidr.split('/').next()?.parse().ok()
}

#[cfg(test)]
mod tests;
