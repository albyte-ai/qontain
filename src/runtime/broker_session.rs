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

/// A running broker. Its listeners stop when the session is dropped.
pub struct BrokerSession {
    broker: Arc<EgressBroker>,
    port: u16,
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
        let replaying = replay.is_some();
        let mut broker = EgressBroker::new(UsageStore::new()?)
            .with_control_token(std::env::var("QONTAIN_CONTROL_TOKEN").ok());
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

        // Loopback, plus the addresses agents' traffic arrives at: the
        // native sandboxes' broker address and the docker bridge. Never a
        // wildcard unless QONTAIN_BROKER_BIND asks for one.
        let bind_ip = broker_bind_ip();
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
        let listeners = listeners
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
        Ok(Self {
            broker,
            port,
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
    Ok(AgentPolicy {
        agent_name: name.to_string(),
        source_ips: vec![],
        allowed_hosts: network.outbound.clone(),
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

fn broker_bind_ip() -> std::net::IpAddr {
    std::env::var("QONTAIN_BROKER_BIND")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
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
