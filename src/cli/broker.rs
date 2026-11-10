use clap::Args;
use qontain::network::broker::{AgentPolicy, Credential, EgressBroker, Wire};
#[cfg(test)]
use qontain::runtime::broker_session::check_and_trip_breaker;
use qontain::spec::broker::{BrokerConfig, BudgetStoreConfig};
use qontain::spec::credentials::resolve_credentials;
use qontain::spec::name::parse_wire_source;
use qontain::state::budget_store::LeasedBudgets;
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};

/// Run the egress broker standalone — as a sidecar next to agents in an ECS
/// task, a k8s pod, or on a bare EC2 host — WITHOUT compose or the
/// supervisor. Agents point their LLM SDK base URL at this broker and get
/// attribution, allowlist, budget admission, metering, and flight recording.
#[derive(Args)]
pub struct BrokerArgs {
    /// Path to the broker config (agents + wires)
    #[arg(short, long, default_value = "qontain-broker.yaml")]
    pub config: String,

    /// Address to bind. Containers in one ECS task or Kubernetes pod share
    /// a network namespace, so a sidecar reaches it on loopback.
    #[arg(short, long, default_value = "127.0.0.1:9900")]
    pub bind: String,

    /// Allow a non-loopback --bind without QONTAIN_BROKER_TOKEN, leaving
    /// the broker's control endpoints open to the network
    #[arg(long, default_value_t = false)]
    pub insecure_public_bind: bool,
}

/// A bind other than loopback exposes the broker, including its breaker
/// control endpoint, to the network: that needs a token, or an explicit
/// opt-out.
fn check_bind(addr: SocketAddr, auth_on: bool, insecure_public_bind: bool) -> anyhow::Result<()> {
    if addr.ip().is_loopback() || auth_on || insecure_public_bind {
        return Ok(());
    }
    anyhow::bail!(
        "refusing to bind {addr} without authentication: set QONTAIN_BROKER_TOKEN, bind a \
         loopback address, or pass --insecure-public-bind"
    )
}

/// Register a config's agents and wires on a broker. Every agent's
/// credentials and every wire key are read from this process's environment
/// or files first, so a missing secret fails the start before anything is
/// registered.
pub async fn apply_config(config: &BrokerConfig, broker: &EgressBroker) -> anyhow::Result<()> {
    let mut policies = Vec::with_capacity(config.agents.len());
    for agent in &config.agents {
        let credentials = resolve_credentials(&agent.credentials)
            .map_err(|e| anyhow::anyhow!("agent '{}': {e}", agent.name))?
            .iter()
            .map(Credential::from_resolved)
            .collect::<anyhow::Result<Vec<_>>>()?;
        let (allowed_hosts, outbound_rules) = qontain::spec::outbound::split(&agent.outbound);
        policies.push(AgentPolicy {
            agent_name: agent.name.clone(),
            source_ips: agent.source_ips.clone(),
            allowed_hosts,
            outbound_rules,
            budget: agent.budget.clone(),
            tools_allowed: agent.tools.clone(),
            credentials,
            unmetered: agent.unmetered.clone(),
            record: agent.record,
        });
    }
    let mut wires = Vec::with_capacity(config.wires.len());
    for wire in &config.wires {
        let (from_agent, channel) = parse_wire_source(&wire.from)?;
        wires.push(Wire {
            from_agent: from_agent.to_string(),
            channel,
            to_agent: wire.to.clone(),
            to_addr: wire.to_addr.clone(),
            schema: wire.schema.clone(),
            key: wire
                .key
                .resolve()
                .map_err(|e| anyhow::anyhow!("wire '{}': {e}", wire.from))?,
        });
    }
    for policy in policies {
        broker.try_register(policy).await?;
    }
    for wire in wires {
        broker.try_add_wire(wire).await?;
    }
    Ok(())
}

/// Build and bind a broker from a config and bind address, without serving
/// it: auth, flight recorder, shared budgets, policies and wires, and the
/// aggregate breaker. Returns the bound address, the broker, its run id,
/// and the shared budgets, whose leases go back on shutdown.
pub async fn build_broker(
    config: &BrokerConfig,
    addr: SocketAddr,
    token: Option<String>,
    metrics_auth: bool,
) -> anyhow::Result<(
    SocketAddr,
    qontain::network::broker::BoundBroker,
    String,
    Option<Arc<LeasedBudgets>>,
)> {
    config.validate()?;
    qontain::network::broker::extra_roots()?;
    let mut broker = EgressBroker::new(UsageStore::new()?)
        .with_auth_token(token)
        .with_control_token(std::env::var("QONTAIN_CONTROL_TOKEN").ok())
        .with_metrics_auth(metrics_auth)
        .with_prices(qontain::network::provider::prices::Prices::load_default(
            &config.prices,
        )?);

    let run_id = format!("broker-{}", &uuid::Uuid::new_v4().to_string()[..8]);
    let shared = match &config.budget_store {
        Some(store) => {
            let leased = Arc::new(shared_budgets(store, config, broker.breaker(), &run_id).await?);
            broker = broker.with_budget_store(leased.clone());
            Some(leased)
        }
        None => {
            if let Some(ceiling) = config.max_total_cost_usd {
                let agents = config.agents.iter().map(|a| a.name.clone());
                broker = broker.with_cost_ceiling(agents, ceiling);
            }
            None
        }
    };
    let log = Arc::new(qontain::state::events::EventLog::create(&run_id)?);
    broker.attach_event_log(log).await;

    if let Err(e) = apply_config(config, &broker).await {
        if let Some(leased) = &shared {
            leased.shutdown().await;
        }
        return Err(e);
    }

    match (&shared, config.max_total_cost_usd) {
        (Some(leased), _) => leased.start(),
        (None, Some(ceiling)) => {
            let agents: Vec<String> = config.agents.iter().map(|a| a.name.clone()).collect();
            tokio::spawn(qontain::runtime::broker_session::watch_cost_ceiling(
                UsageStore::new()?,
                agents,
                ceiling,
                broker.breaker(),
            ));
        }
        (None, None) => {}
    }

    let (local, bound) = broker.bind(addr).await?;
    Ok((local, bound, run_id, shared))
}

/// Connect to the config's budget store as broker `broker_id`, and register
/// every agent's budget with the group.
#[cfg(feature = "budget-redis")]
async fn shared_budgets(
    store: &BudgetStoreConfig,
    config: &BrokerConfig,
    breaker: Arc<std::sync::atomic::AtomicBool>,
    broker_id: &str,
) -> anyhow::Result<LeasedBudgets> {
    use qontain::state::budget_store::{LeaseOptions, RedisBackend};
    let ca = match &store.ca_file {
        Some(path) => Some(
            std::fs::read(path)
                .map_err(|e| anyhow::anyhow!("budget_store: cannot read ca_file {path}: {e}"))?,
        ),
        None => None,
    };
    let backend = RedisBackend::new(&store.url, store.password()?.as_deref(), ca)?;
    let options = LeaseOptions {
        on_store_loss: store.on_store_loss,
        ..LeaseOptions::default()
    };
    let leased = LeasedBudgets::connect(
        Arc::new(backend),
        UsageStore::new()?,
        &store.group,
        broker_id,
        &store.run,
        options,
        config.max_total_cost_usd,
        breaker,
    )
    .await?;
    for agent in &config.agents {
        leased.register(&agent.name, agent.budget.as_ref()).await?;
    }
    Ok(leased)
}

#[cfg(not(feature = "budget-redis"))]
async fn shared_budgets(
    _store: &BudgetStoreConfig,
    _config: &BrokerConfig,
    _breaker: Arc<std::sync::atomic::AtomicBool>,
    _broker_id: &str,
) -> anyhow::Result<LeasedBudgets> {
    anyhow::bail!("budget_store needs qontain built with the budget-redis feature")
}

pub async fn execute(args: BrokerArgs) -> anyhow::Result<()> {
    let raw = std::fs::read_to_string(&args.config)
        .map_err(|e| anyhow::anyhow!("Failed to read broker config {}: {}", args.config, e))?;
    let config = BrokerConfig::parse(&raw).map_err(|e| anyhow::anyhow!("{}: {e}", args.config))?;

    let addr: SocketAddr = args
        .bind
        .parse()
        .map_err(|e| anyhow::anyhow!("Invalid --bind address {:?}: {}", args.bind, e))?;

    // The token comes from the environment, not the config file or the
    // command line, so it does not show up in logs or `ps`.
    let token = std::env::var("QONTAIN_BROKER_TOKEN")
        .ok()
        .filter(|t| !t.is_empty());
    let auth_on = token.is_some();
    check_bind(addr, auth_on, args.insecure_public_bind)?;
    if !addr.ip().is_loopback() && !auth_on {
        eprintln!("warning: broker on {addr} has no authentication (--insecure-public-bind)");
    }
    // Opt-in: also gate /metrics behind the token (default open for scrapers).
    let metrics_auth = std::env::var("QONTAIN_METRICS_AUTH").is_ok_and(|v| v == "1");

    let (local, bound, run_id, shared) = build_broker(&config, addr, token, metrics_auth).await?;
    println!("qontain broker listening on {local}");
    println!("  flight recorder: {run_id}");
    if let Some(store) = &config.budget_store {
        println!(
            "  budget store: group {} (broker {run_id}, breaker shared)",
            store.group
        );
    }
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
    if let Some(leased) = shared {
        match tokio::time::timeout(std::time::Duration::from_secs(5), leased.shutdown()).await {
            Ok(()) => println!("  budget leases returned"),
            Err(_) => eprintln!("warning: budget leases not returned; they expire in 30s"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_conflicting_config_fails_instead_of_being_half_applied() {
        let dir = tempfile::tempdir().unwrap();
        let agent = |name: &str| qontain::spec::broker::AgentConfig {
            name: name.into(),
            source_ips: vec!["10.0.0.5".into()],
            outbound: vec![],
            tools: vec![],
            budget: None,
            credentials: Default::default(),
            unmetered: vec![],
            record: Default::default(),
        };
        let shared_ip = BrokerConfig {
            agents: vec![agent("a"), agent("b")],
            wires: vec![],
            max_total_cost_usd: None,
            prices: Default::default(),
            budget_store: None,
        };
        let broker = EgressBroker::new_insecure_for_tests(usage_store(&dir));
        let err = apply_config(&shared_ip, &broker).await.unwrap_err();
        assert!(format!("{err:#}").contains("10.0.0.5"), "{err:#}");

        let key_file = dir.path().join("wire.key");
        std::fs::write(&key_file, "k".repeat(32)).unwrap();
        let wire = || qontain::spec::broker::WireConfig {
            from: "a.out".into(),
            to: "b".into(),
            to_addr: "127.0.0.1:9".into(),
            schema: None,
            key: qontain::spec::broker::WireKeySource {
                from_env: None,
                from_file: Some(key_file.to_string_lossy().into_owned()),
            },
        };
        let duplicate_wire = BrokerConfig {
            agents: vec![],
            wires: vec![wire(), wire()],
            max_total_cost_usd: None,
            prices: Default::default(),
            budget_store: None,
        };
        let broker = EgressBroker::new_insecure_for_tests(usage_store(&dir));
        let err = apply_config(&duplicate_wire, &broker).await.unwrap_err();
        assert!(err.to_string().contains("already wired"), "{err}");
    }

    fn usage_store(dir: &tempfile::TempDir) -> UsageStore {
        UsageStore::with_path(dir.path().join("u.json")).unwrap()
    }

    #[test]
    fn aggregate_breaker_trips_only_when_ceiling_reached() {
        let dir = tempfile::tempdir().unwrap();
        let usage = usage_store(&dir);
        usage.record("a", 0, 0, 3.0, 0, 0).unwrap();
        usage.record("b", 0, 0, 3.0, 0, 0).unwrap();
        let agents = vec!["a".to_string(), "b".to_string()];
        let breaker = AtomicBool::new(false);

        assert!(!check_and_trip_breaker(&usage, &agents, 10.0, &breaker));
        assert!(!breaker.load(Ordering::Relaxed));

        assert!(check_and_trip_breaker(&usage, &agents, 5.0, &breaker));
        assert!(breaker.load(Ordering::Relaxed));
    }

    #[test]
    fn breaker_trips_again_after_a_reset_while_over_the_ceiling() {
        let dir = tempfile::tempdir().unwrap();
        let usage = usage_store(&dir);
        usage.record("a", 0, 0, 6.0, 0, 0).unwrap();
        let agents = vec!["a".to_string()];
        let breaker = AtomicBool::new(false);
        assert!(check_and_trip_breaker(&usage, &agents, 5.0, &breaker));

        // An operator resets it; spend is still over the ceiling.
        breaker.store(false, Ordering::Relaxed);
        assert!(check_and_trip_breaker(&usage, &agents, 5.0, &breaker));
        assert!(breaker.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn the_breaker_task_keeps_watching_after_a_trip() {
        let home = tempfile::tempdir().unwrap();
        let usage = usage_store(&home);
        usage.record("a", 0, 0, 6.0, 0, 0).unwrap();
        let breaker = std::sync::Arc::new(AtomicBool::new(false));
        let watched = breaker.clone();
        let agents = vec!["a".to_string()];
        let task = tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                check_and_trip_breaker(&usage, &agents, 5.0, &watched);
            }
        });
        for _ in 0..3 {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !breaker.load(Ordering::Relaxed) {
                assert!(
                    std::time::Instant::now() < deadline,
                    "breaker never re-tripped"
                );
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            breaker.store(false, Ordering::Relaxed);
        }
        task.abort();
    }

    #[test]
    fn public_bind_needs_a_token_or_explicit_opt_in() {
        let public: SocketAddr = "0.0.0.0:9900".parse().unwrap();
        let loopback: SocketAddr = "127.0.0.1:9900".parse().unwrap();
        let err = check_bind(public, false, false).unwrap_err().to_string();
        assert!(err.contains("QONTAIN_BROKER_TOKEN"), "{err}");
        assert!(check_bind(public, true, false).is_ok());
        assert!(check_bind(public, false, true).is_ok());
        assert!(check_bind(loopback, false, false).is_ok());
        assert!(check_bind("[::1]:1".parse().unwrap(), false, false).is_ok());
    }

    /// An upstream that answers POST /v1/messages.
    async fn upstream() -> SocketAddr {
        let up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = up.local_addr().unwrap();
        tokio::spawn(async move {
            let app =
                axum::Router::new().route("/v1/messages", axum::routing::post(|| async { "ok" }));
            axum::serve(up, app).await.unwrap();
        });
        addr
    }

    #[tokio::test]
    async fn apply_registers_policy_so_broker_attributes_and_allows() {
        let up_addr = upstream().await;
        let dir = tempfile::tempdir().unwrap();
        let cfg = BrokerConfig::parse(&format!(
            "agents:\n  - name: a\n    source_ips: [\"127.0.0.1\"]\n    outbound: [\"127.0.0.1:{}\"]\n",
            up_addr.port()
        ))
        .unwrap();

        let broker = EgressBroker::new_insecure_for_tests(usage_store(&dir));
        apply_config(&cfg, &broker).await.unwrap();
        let (addr, bound) = broker
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = bound.serve().await;
        });

        let c = reqwest::Client::new();
        let ok = c
            .post(format!(
                "http://{addr}/egress/127.0.0.1:{}/v1/messages",
                up_addr.port()
            ))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), 200);
        let _ = ok.bytes().await;

        let denied = c
            .post(format!("http://{addr}/egress/evil.com/x"))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), 403);
    }

    #[tokio::test]
    async fn applied_wires_deliver_only_conforming_messages() {
        let dir = tempfile::tempdir().unwrap();
        let inbox = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbox_addr = inbox.local_addr().unwrap();
        tokio::spawn(async move {
            let app = axum::Router::new().fallback(|| async { "delivered" });
            axum::serve(inbox, app).await.unwrap();
        });
        let key_file = dir.path().join("coder.key");
        std::fs::write(&key_file, "k".repeat(32)).unwrap();
        let key_file = key_file.display();
        let cfg = BrokerConfig::parse(&format!(
            r#"
agents:
  - name: researcher
    source_ips: ["127.0.0.1"]
  - name: coder
    source_ips: ["127.0.0.2"]
wires:
  - from: researcher.findings
    to: coder
    to_addr: "{inbox_addr}"
    key: {{from_file: "{key_file}"}}
    schema:
      type: object
      required: [topic]
      additionalProperties: false
      properties:
        topic: {{type: string}}
"#
        ))
        .unwrap();
        let broker = EgressBroker::new_insecure_for_tests(usage_store(&dir));
        apply_config(&cfg, &broker).await.unwrap();
        let (addr, bound) = broker
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = bound.serve().await;
        });

        let send = |body: &'static str| {
            let url = format!("http://{addr}/channels/findings");
            async move {
                reqwest::Client::new()
                    .post(url)
                    .header("content-type", "application/json")
                    .body(body)
                    .send()
                    .await
                    .unwrap()
                    .status()
            }
        };
        assert_eq!(send(r#"{"topic":"x"}"#).await, 200);
        assert_eq!(send(r#"{"topic":"x","extra":1}"#).await, 422);
        assert_eq!(send(r#"{}"#).await, 422);
    }
}
