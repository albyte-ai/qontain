use clap::Args;
use qontain::network::broker::{AgentPolicy, EgressBroker, Wire};
use qontain::spec::Budget;
use qontain::state::usage::UsageStore;
use serde::Deserialize;
use std::net::SocketAddr;

/// Run the egress broker standalone — as a sidecar next to agents in an ECS
/// task, a k8s pod, or on a bare EC2 host — WITHOUT compose or the
/// supervisor. Agents point their LLM SDK base URL at this broker and get
/// attribution, allowlist, budget admission, metering, and flight recording.
#[derive(Args)]
pub struct BrokerArgs {
    /// Path to the broker config (agents + wires). See BrokerConfig.
    #[arg(short, long, default_value = "qontain-broker.yaml")]
    pub config: String,

    /// Address to bind. Default 0.0.0.0:9900. Use 127.0.0.1 to keep it
    /// host-local, or the pod/task IP for sidecar reachability.
    #[arg(short, long, default_value = "0.0.0.0:9900")]
    pub bind: String,
}

/// Standalone broker config file (YAML).
#[derive(Debug, Deserialize)]
pub struct BrokerConfig {
    #[serde(default)]
    pub agents: Vec<AgentConfig>,
    #[serde(default)]
    pub wires: Vec<WireConfig>,
}

#[derive(Debug, Deserialize)]
pub struct AgentConfig {
    pub name: String,
    /// Source IPs attributed to this agent (the agent container/pod IP, or
    /// 127.0.0.1 for a co-located sidecar).
    pub source_ips: Vec<String>,
    #[serde(default)]
    pub outbound: Vec<String>,
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default)]
    pub budget: Option<Budget>,
}

#[derive(Debug, Deserialize)]
pub struct WireConfig {
    /// "agent.channel"
    pub from: String,
    /// destination agent name
    pub to: String,
    /// destination address "host:port"
    pub to_addr: String,
    #[serde(default)]
    pub schema: Option<serde_json::Value>,
}

impl BrokerConfig {
    /// Parse a broker config from YAML text.
    pub fn parse(yaml: &str) -> anyhow::Result<Self> {
        serde_yaml::from_str(yaml)
            .map_err(|e| anyhow::anyhow!("Failed to parse broker config: {}", e))
    }

    /// Register this config's agents and wires onto a broker. Separated from
    /// `execute` so it is unit-testable without spawning the process.
    pub async fn apply_to(&self, broker: &EgressBroker) -> anyhow::Result<()> {
        for agent in &self.agents {
            broker
                .register(AgentPolicy {
                    agent_name: agent.name.clone(),
                    source_ips: agent.source_ips.clone(),
                    allowed_hosts: agent.outbound.clone(),
                    budget: agent.budget.clone(),
                    tools_allowed: agent.tools.clone(),
                })
                .await;
        }
        for wire in &self.wires {
            let (from_agent, channel) = wire.from.split_once('.').ok_or_else(|| {
                anyhow::anyhow!("Wire 'from' must be 'agent.channel': {}", wire.from)
            })?;
            broker
                .add_wire(Wire {
                    from_agent: from_agent.to_string(),
                    channel: channel.to_string(),
                    to_agent: wire.to.clone(),
                    to_addr: wire.to_addr.clone(),
                    schema: wire.schema.clone(),
                })
                .await;
        }
        Ok(())
    }
}

pub async fn execute(args: BrokerArgs) -> anyhow::Result<()> {
    let raw = std::fs::read_to_string(&args.config)
        .map_err(|e| anyhow::anyhow!("Failed to read broker config {}: {}", args.config, e))?;
    let config = BrokerConfig::parse(&raw)?;

    let addr: SocketAddr = args
        .bind
        .parse()
        .map_err(|e| anyhow::anyhow!("Invalid --bind address {:?}: {}", args.bind, e))?;

    let broker = EgressBroker::new(UsageStore::new()?);

    // Flight recorder for this standalone session.
    let run_id = format!("broker-{}", &uuid::Uuid::new_v4().to_string()[..8]);
    let log = std::sync::Arc::new(qontain::state::events::EventLog::create(&run_id)?);
    broker.attach_event_log(log).await;

    config.apply_to(&broker).await?;

    let (local, bound) = broker.bind(addr).await?;
    println!("qontain broker listening on {local}");
    println!("  flight recorder: {run_id}");
    println!("  agents: {}", config.agents.len());
    println!("  wires: {}", config.wires.len());
    println!("  metrics: http://{local}/metrics   health: http://{local}/healthz");
    println!("Point your agent's ANTHROPIC_BASE_URL at http://{local}/egress/api.anthropic.com");

    // Serve until SIGTERM/SIGINT so it behaves as a well-mannered sidecar
    // (ECS/k8s send SIGTERM on shutdown).
    let serve = tokio::spawn(async move { bound.serve().await });
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => println!("\nInterrupted; broker shutting down"),
        _ = sigterm.recv() => println!("SIGTERM received; broker shutting down"),
        r = serve => {
            match r {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e),
                Err(e) => return Err(anyhow::anyhow!("broker task panicked: {}", e)),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use qontain::state::usage::UsageStore;

    #[test]
    fn parse_rejects_invalid_yaml() {
        assert!(BrokerConfig::parse("not: [valid").is_err());
    }

    #[test]
    fn parse_accepts_agents_and_wires() {
        let cfg = BrokerConfig::parse(
            r#"
agents:
  - name: researcher
    source_ips: ["127.0.0.1", "10.0.0.5"]
    outbound: ["api.anthropic.com"]
    tools: ["web-search"]
    budget:
      max_tokens: 1000
wires:
  - from: researcher.findings
    to: coder
    to_addr: "127.0.0.1:8080"
"#,
        )
        .unwrap();
        assert_eq!(cfg.agents.len(), 1);
        assert_eq!(cfg.agents[0].source_ips.len(), 2);
        assert_eq!(cfg.wires.len(), 1);
        assert_eq!(cfg.wires[0].to, "coder");
    }

    #[tokio::test]
    async fn apply_registers_policy_so_broker_attributes_and_allows() {
        // An upstream the agent is allowed to reach.
        let up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up.local_addr().unwrap();
        tokio::spawn(async move {
            let app =
                axum::Router::new().route("/v1/messages", axum::routing::post(|| async { "ok" }));
            axum::serve(up, app).await.unwrap();
        });

        let dir = tempfile::tempdir().unwrap();
        let cfg = BrokerConfig::parse(&format!(
            r#"
agents:
  - name: a
    source_ips: ["127.0.0.1"]
    outbound: ["127.0.0.1:{}"]
"#,
            up_addr.port()
        ))
        .unwrap();

        let broker = EgressBroker::new_insecure_for_tests(
            UsageStore::with_path(dir.path().join("u.json")).unwrap(),
        );
        cfg.apply_to(&broker).await.unwrap();
        let (addr, bound) = broker
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = bound.serve().await;
        });

        // Allowed host -> forwarded (200); a disallowed host -> 403. This
        // proves apply_to() wired the policy through.
        let c = reqwest::Client::new();
        let ok = c
            .post(format!(
                "http://{}/egress/127.0.0.1:{}/v1/messages",
                addr,
                up_addr.port()
            ))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), 200);
        let _ = ok.bytes().await;

        let denied = c
            .post(format!("http://{}/egress/evil.com/x", addr))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), 403);
    }

    #[tokio::test]
    async fn apply_rejects_malformed_wire() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = BrokerConfig::parse(
            r#"
agents:
  - name: a
    source_ips: ["127.0.0.1"]
wires:
  - from: "no-dot-here"
    to: b
    to_addr: "127.0.0.1:8080"
"#,
        )
        .unwrap();
        let broker = EgressBroker::new_insecure_for_tests(
            UsageStore::with_path(dir.path().join("u.json")).unwrap(),
        );
        assert!(cfg.apply_to(&broker).await.is_err());
    }
}
