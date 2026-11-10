//! The egress broker for one run: started, bound where agents reach it,
//! and shut down with the session.

use crate::network::broker::wire_auth::WIRE_KEY_ENV;
use crate::network::broker::{
    AgentPolicy, Credential, EgressBroker, RegistrationGuard, ReplayCache, Wire, WireKey,
};
use crate::runtime::{AbortOnDrop, BrokerHandle};
use crate::spec::credentials::{credential_env_conflicts, resolve_credentials};
use crate::spec::{AgentSpec, ComposeSpec};
use crate::state::usage::UsageStore;
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// A running broker. Its listeners stop when the session is dropped.
pub struct BrokerSession {
    broker: Arc<EgressBroker>,
    port: u16,
    /// QONTAIN_BROKER_TOKEN, which the session's agents are given.
    token: Option<String>,
    /// Replay answers from a recording, so no upstream credential is used.
    replay: bool,
    /// The key each wire destination verifies its deliveries with.
    wire_keys: HashMap<String, WireKey>,
    _listeners: Vec<AbortOnDrop>,
}

impl BrokerSession {
    /// Start the broker for a compose run: attach a flight recorder,
    /// optionally enable replay, declare the compose wires, bind, and serve.
    pub async fn start(compose: &ComposeSpec, replay: Option<ReplayCache>) -> Result<Self> {
        let wires = wire_targets(compose)?;
        // Read every agent's credentials before anything starts, so a
        // missing secret fails the run instead of a later agent's start.
        if replay.is_none() {
            for (name, service) in &compose.agents {
                resolve_credentials(&service.credentials)
                    .with_context(|| format!("agent {name}"))?;
            }
        }
        crate::network::broker::extra_roots()?;
        let replaying = replay.is_some();
        let token = broker_token();
        // Loopback, plus the addresses agents' traffic arrives at: the
        // native sandboxes' broker address and the docker bridge. Never a
        // wildcard unless QONTAIN_BROKER_BIND asks for one.
        let bind_ip = broker_bind_ip()?;
        check_bind(bind_ip, token.is_some())?;
        let mut broker = EgressBroker::new(UsageStore::new()?)
            .with_auth_token(token.clone())
            .with_control_token(std::env::var("QONTAIN_CONTROL_TOKEN").ok())
            .with_metrics_auth(std::env::var("QONTAIN_METRICS_AUTH").is_ok_and(|v| v == "1"))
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
        let broker = Arc::new(broker);

        let run_id = format!("run-{}", &uuid::Uuid::new_v4().to_string()[..8]);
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

        let (addr, bound) = broker.bind(std::net::SocketAddr::new(bind_ip, 0)).await?;
        let port = addr.port();
        let mut listeners = vec![bound];
        if !bind_ip.is_unspecified() {
            for ip in agent_facing_broker_ips().await {
                match broker.bind(std::net::SocketAddr::new(ip, port)).await {
                    Ok((_, bound)) => listeners.push(bound),
                    Err(e) => {
                        tracing::warn!(%ip, error = %e, "Broker not reachable from agents on this address")
                    }
                }
            }
        }
        let mut listeners: Vec<AbortOnDrop> = listeners
            .into_iter()
            .map(|listener| {
                AbortOnDrop(tokio::spawn(async move {
                    if let Err(e) = listener.serve().await {
                        tracing::error!(error = %e, "Egress broker listener exited");
                    }
                }))
            })
            .collect();
        println!("  Egress broker on :{port}");
        if token.is_some() {
            println!("  Broker auth: on (agents get QONTAIN_BROKER_TOKEN)");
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
            wire_keys,
            _listeners: listeners,
        })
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
            return agent_policy(name, &spec, run_env);
        }
        agent_policy(name, spec, run_env)
    }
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
            Ok(Wire {
                from_agent: from_agent.to_string(),
                channel: channel.to_string(),
                to_agent: wire.to.clone(),
                to_addr: format!("127.0.0.1:{port}"),
                schema: wire.schema.clone(),
                key: match keys.get(wire.to.as_str()) {
                    Some(key) => key.clone(),
                    None => {
                        let key = WireKey::generate()?;
                        keys.insert(&wire.to, key.clone());
                        key
                    }
                },
            })
        })
        .collect()
}

/// QONTAIN_BROKER_TOKEN, unless unset or empty.
fn broker_token() -> Option<String> {
    std::env::var("QONTAIN_BROKER_TOKEN")
        .ok()
        .filter(|t| !t.is_empty())
}

fn broker_bind_ip() -> Result<std::net::IpAddr> {
    match std::env::var("QONTAIN_BROKER_BIND") {
        Ok(v) => v
            .parse()
            .with_context(|| format!("QONTAIN_BROKER_BIND {v:?} is not an IP address")),
        Err(_) => Ok(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
    }
}

/// A QONTAIN_BROKER_BIND other than loopback exposes the broker, its tool
/// and channel routes and its breaker control endpoint to the network:
/// that needs a token, as for `qontain broker --bind`.
pub fn check_bind(ip: std::net::IpAddr, auth_on: bool) -> Result<()> {
    if ip.is_loopback() || auth_on {
        return Ok(());
    }
    anyhow::bail!(
        "refusing to bind the broker on {ip} (QONTAIN_BROKER_BIND) without authentication: \
         set QONTAIN_BROKER_TOKEN, or unset QONTAIN_BROKER_BIND to listen on loopback and \
         the agents' internal addresses only"
    )
}

/// How often the aggregate spend is summed. Admission enforces the ceiling
/// on estimates; this catches metered usage beyond them, and spend other
/// processes recorded.
pub const BREAKER_POLL: std::time::Duration = std::time::Duration::from_secs(2);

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
            "Aggregate cost ceiling exceeded — circuit breaker TRIPPED, all egress halted"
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
async fn agent_facing_broker_ips() -> Vec<std::net::IpAddr> {
    tokio::task::spawn_blocking(|| {
        let mut ips = Vec::new();
        #[cfg(native_sandbox)]
        match qontain_native::network::ensure_broker_address() {
            Ok(ip) => ips.push(std::net::IpAddr::V4(ip)),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_public_broker_bind_needs_a_token() {
        let public: std::net::IpAddr = "0.0.0.0".parse().unwrap();
        let err = check_bind(public, false).unwrap_err().to_string();
        assert!(err.contains("QONTAIN_BROKER_TOKEN"), "{err}");
        assert!(err.contains("QONTAIN_BROKER_BIND"), "{err}");
        assert!(check_bind("10.1.2.3".parse().unwrap(), false).is_err());
        assert!(check_bind(public, true).is_ok());
        assert!(check_bind("127.0.0.1".parse().unwrap(), false).is_ok());
        assert!(check_bind("::1".parse().unwrap(), false).is_ok());
    }

    #[test]
    fn wires_go_to_the_targets_first_published_port() {
        let compose = ComposeSpec::parse(
            "agents:\n  a:\n    image: a\n  b:\n    image: b\n    ports: [\"18202:8080\", \"18203:9\"]\n\
             wires:\n  - from: a.findings\n    to: b\n",
        )
        .unwrap();
        let wires = wire_targets(&compose).unwrap();
        assert_eq!(wires.len(), 1);
        assert_eq!(wires[0].to_addr, "127.0.0.1:18202");
        assert_eq!(
            (wires[0].from_agent.as_str(), wires[0].channel.as_str()),
            ("a", "findings")
        );
    }

    #[test]
    fn each_destination_gets_its_own_key_for_every_wire_to_it() {
        let compose = ComposeSpec::parse(
            "agents:\n  a:\n    image: a\n    ports: [\"18210:8080\"]\n  b:\n    image: b\n    \
             ports: [\"18211:8080\"]\nwires:\n  - from: a.x\n    to: b\n  - from: a.y\n    to: b\n  \
             - from: b.z\n    to: a\n",
        )
        .unwrap();
        let wires = wire_targets(&compose).unwrap();
        assert_eq!(wires[0].key.expose(), wires[1].key.expose());
        assert_ne!(wires[0].key.expose(), wires[2].key.expose());
        assert_ne!(
            wire_targets(&compose).unwrap()[0].key.expose(),
            wires[0].key.expose(),
            "a new key per run"
        );
    }

    #[test]
    fn a_wire_to_an_agent_without_a_port_is_refused() {
        let compose = ComposeSpec::parse(
            "agents:\n  a:\n    image: a\n  b:\n    image: b\nwires:\n  - from: a.x\n    to: b\n",
        )
        .unwrap();
        let err = format!("{:#}", wire_targets(&compose).unwrap_err());
        assert!(err.contains("publishes no port"), "{err}");
        assert!(!err.contains("8080"), "{err}");
    }
}
