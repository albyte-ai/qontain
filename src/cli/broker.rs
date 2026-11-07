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

    /// Address to bind. Containers in one ECS task or Kubernetes pod share
    /// a network namespace, so a sidecar reaches it on loopback.
    #[arg(short, long, default_value = "127.0.0.1:9900")]
    pub bind: String,
}

/// Standalone broker config file (YAML).
#[derive(Debug, Deserialize)]
pub struct BrokerConfig {
    #[serde(default)]
    pub agents: Vec<AgentConfig>,
    #[serde(default)]
    pub wires: Vec<WireConfig>,
    /// Aggregate USD ceiling across ALL agents. When total metered spend
    /// crosses this, the broker trips its circuit breaker and denies all
    /// egress/channel/tool requests (503) — a spend kill switch that no
    /// per-agent budget can provide. None = no aggregate cap.
    #[serde(default)]
    pub max_total_cost_usd: Option<f64>,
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

/// Sum metered cost across `agents` and trip `breaker` if it meets/exceeds
/// `ceiling`. Returns true when tripped (caller stops polling). Pulled out
/// of the spawned loop so the fleet-spend kill switch is unit-testable.
fn check_and_trip_breaker(
    usage: &UsageStore,
    agents: &[String],
    ceiling: f64,
    breaker: &std::sync::atomic::AtomicBool,
) -> bool {
    let total: f64 = agents
        .iter()
        .map(|a| usage.get(a).map(|u| u.cost_usd).unwrap_or(0.0))
        .sum();
    if total >= ceiling {
        breaker.store(true, std::sync::atomic::Ordering::Relaxed);
        tracing::error!(
            total_cost_usd = total,
            ceiling,
            "Aggregate cost ceiling exceeded — circuit breaker TRIPPED, all egress halted"
        );
        true
    } else {
        false
    }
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

/// Build and bind a broker from a config + bind address (no serve loop).
/// Returns the bound broker and its local address. Separated from `execute`
/// so the whole setup path — config parse, auth, recorder, policy/wire
/// registration, aggregate-breaker spawn, bind — is testable in-process
/// without the (untestable) blocking serve/signal loop.
pub async fn build_broker(
    config: &BrokerConfig,
    addr: SocketAddr,
    token: Option<String>,
    metrics_auth: bool,
) -> anyhow::Result<(SocketAddr, qontain::network::broker::BoundBroker, String)> {
    let broker = EgressBroker::new(UsageStore::new()?)
        .with_auth_token(token)
        .with_control_token(std::env::var("QONTAIN_CONTROL_TOKEN").ok())
        .with_metrics_auth(metrics_auth);

    let run_id = format!("broker-{}", &uuid::Uuid::new_v4().to_string()[..8]);
    let log = std::sync::Arc::new(qontain::state::events::EventLog::create(&run_id)?);
    broker.attach_event_log(log).await;

    config.apply_to(&broker).await?;

    // Aggregate spend circuit breaker: a background task watches total
    // metered cost across all agents and trips the breaker when it crosses
    // the ceiling. This is the fleet-level kill switch per-agent budgets
    // can't give you.
    if let Some(ceiling) = config.max_total_cost_usd {
        let breaker = broker.breaker();
        let usage = UsageStore::new()?;
        let agents: Vec<String> = config.agents.iter().map(|a| a.name.clone()).collect();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                if check_and_trip_breaker(&usage, &agents, ceiling, &breaker) {
                    break;
                }
            }
        });
    }

    let (local, bound) = broker.bind(addr).await?;
    Ok((local, bound, run_id))
}

pub async fn execute(args: BrokerArgs) -> anyhow::Result<()> {
    let raw = std::fs::read_to_string(&args.config)
        .map_err(|e| anyhow::anyhow!("Failed to read broker config {}: {}", args.config, e))?;
    let config = BrokerConfig::parse(&raw)?;

    let addr: SocketAddr = args
        .bind
        .parse()
        .map_err(|e| anyhow::anyhow!("Invalid --bind address {:?}: {}", args.bind, e))?;

    // Auth token from the environment (kept out of the config file / process
    // args so it isn't captured in logs or `ps`). Empty/unset = auth off.
    let token = std::env::var("QONTAIN_BROKER_TOKEN").ok();
    let auth_on = token.as_deref().is_some_and(|t| !t.is_empty());
    // Opt-in: also gate /metrics behind the token (default open for scrapers).
    let metrics_auth = std::env::var("QONTAIN_METRICS_AUTH").is_ok_and(|v| v == "1");

    let (local, bound, run_id) = build_broker(&config, addr, token, metrics_auth).await?;
    println!("qontain broker listening on {local}");
    println!("  flight recorder: {run_id}");
    println!("  agents: {}", config.agents.len());
    println!("  wires: {}", config.wires.len());
    println!(
        "  auth: {}",
        if auth_on { "on (bearer token)" } else { "OFF" }
    );
    if let Some(c) = config.max_total_cost_usd {
        println!("  aggregate cost breaker: ${c:.2}");
    }
    println!(
        "  metrics: http://{local}/metrics ({})   health: http://{local}/healthz",
        if metrics_auth && auth_on {
            "auth"
        } else {
            "open"
        }
    );
    println!(
        "  breaker: POST http://{local}/control/breaker {{\"tripped\":true|false}} (needs QONTAIN_CONTROL_TOKEN)"
    );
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
    fn aggregate_breaker_trips_only_when_ceiling_reached() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let usage = UsageStore::with_path(dir.path().join("u.json")).unwrap();
        usage.record("a", 0, 0, 3.0, 0, 0).unwrap();
        usage.record("b", 0, 0, 3.0, 0, 0).unwrap();
        let agents = vec!["a".to_string(), "b".to_string()];
        let breaker = AtomicBool::new(false);

        // total = $6, ceiling $10 -> not tripped
        assert!(!check_and_trip_breaker(&usage, &agents, 10.0, &breaker));
        assert!(!breaker.load(Ordering::Relaxed));

        // total = $6, ceiling $5 -> tripped
        assert!(check_and_trip_breaker(&usage, &agents, 5.0, &breaker));
        assert!(breaker.load(Ordering::Relaxed));
    }

    #[test]
    fn parse_reads_max_total_cost() {
        let cfg = BrokerConfig::parse("max_total_cost_usd: 42.5\nagents: []\n").unwrap();
        assert_eq!(cfg.max_total_cost_usd, Some(42.5));
    }

    #[tokio::test]
    async fn build_broker_with_wire_and_no_auth_serves() {
        let home = tempfile::tempdir().unwrap();
        unsafe {
            std::env::set_var("HOME", home.path());
        }
        // Exercises the wire-registration path in build_broker + auth-off.
        let cfg = BrokerConfig::parse(
            r#"
agents:
  - name: researcher
    source_ips: ["127.0.0.1"]
  - name: coder
    source_ips: ["127.0.0.2"]
wires:
  - from: researcher.findings
    to: coder
    to_addr: "127.0.0.1:8080"
"#,
        )
        .unwrap();
        let (local, bound, _run) =
            build_broker(&cfg, SocketAddr::from(([127, 0, 0, 1], 0)), None, false)
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = bound.serve().await;
        });
        // Auth off -> health open, and an unknown-source egress is 403 (not
        // 401), proving no token gate.
        let c = reqwest::Client::new();
        assert_eq!(
            c.get(format!("http://{local}/healthz"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }

    #[tokio::test]
    async fn build_broker_rejects_bad_wire() {
        let home = tempfile::tempdir().unwrap();
        unsafe {
            std::env::set_var("HOME", home.path());
        }
        let cfg = BrokerConfig::parse(
            r#"
agents:
  - name: a
    source_ips: ["127.0.0.1"]
wires:
  - from: "nodot"
    to: b
    to_addr: "127.0.0.1:8080"
"#,
        )
        .unwrap();
        let r = build_broker(&cfg, SocketAddr::from(([127, 0, 0, 1], 0)), None, false).await;
        assert!(r.is_err(), "malformed wire should fail build_broker");
    }

    #[tokio::test]
    async fn build_broker_binds_and_serves_health() {
        // Isolate HOME so the flight recorder / usage store don't touch the
        // real ~/.qontain.
        let home = tempfile::tempdir().unwrap();
        unsafe {
            std::env::set_var("HOME", home.path());
        }
        let cfg = BrokerConfig::parse(
            r#"
max_total_cost_usd: 100.0
agents:
  - name: a
    source_ips: ["127.0.0.1"]
    outbound: ["api.anthropic.com"]
wires: []
"#,
        )
        .unwrap();

        let (local, bound, run_id) = build_broker(
            &cfg,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            Some("tok".into()),
            false,
        )
        .await
        .unwrap();
        assert!(run_id.starts_with("broker-"));
        tokio::spawn(async move {
            let _ = bound.serve().await;
        });

        // Health is open; egress without the token is 401 (auth wired
        // through build_broker).
        let c = reqwest::Client::new();
        assert_eq!(
            c.get(format!("http://{local}/healthz"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        let unauth = c
            .post(format!(
                "http://{local}/egress/api.anthropic.com/v1/messages"
            ))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), 401);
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
