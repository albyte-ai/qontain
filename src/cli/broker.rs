use clap::Args;
use qontain::network::broker::{AgentPolicy, Credential, EgressBroker, McpServer, Wire};
#[cfg(test)]
use qontain::runtime::broker_session::check_and_trip_breaker;
use qontain::spec::broker::{BrokerConfig, BudgetStoreConfig};
use qontain::spec::credentials::resolve_credentials;
use qontain::spec::name::parse_wire_source;
use qontain::state::budget_store::{LeaseOptions, LeasedBudgets};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[derive(Args)]
pub struct BrokerArgs {
    /// Path to the broker config (agents + wires)
    #[arg(short, long, default_value = "qontain-broker.yaml")]
    pub config: String,

    /// Address to bind (ip:port); containers in one ECS task or Kubernetes
    /// pod share a network namespace, so a sidecar is reached on loopback
    #[arg(short, long, default_value = "127.0.0.1:9900")]
    pub bind: String,

    /// Allow a non-loopback --bind without QONTAIN_BROKER_TOKEN, leaving
    /// the broker's control endpoints open to the network
    #[arg(long, default_value_t = false)]
    pub insecure_public_bind: bool,
}

/// How long shutdown waits for the shared budget leases to be returned.
const LEASE_RETURN_TIMEOUT: Duration = Duration::from_secs(5);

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
        let mcp = agent
            .mcp
            .iter()
            .map(|(name, server)| McpServer::from_spec(name, server))
            .collect::<anyhow::Result<Vec<_>>>()
            .map_err(|e| anyhow::anyhow!("agent '{}': {e}", agent.name))?;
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
            mcp,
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

    // Shared budgets hold leases from here on: a start that fails must
    // return them, or the other brokers lose that headroom until they
    // expire.
    let bound = match apply_config(config, &broker).await {
        Ok(()) => broker.bind(addr).await,
        Err(e) => Err(e),
    };
    let (local, bound) = match bound {
        Ok(bound) => bound,
        Err(e) => {
            if let Some(leased) = &shared {
                leased.shutdown().await;
            }
            return Err(e);
        }
    };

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
    use qontain::state::budget_store::RedisBackend;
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
    let config = read_config(&args.config)?;
    let addr: SocketAddr = args
        .bind
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid --bind address {:?}: {e}", args.bind))?;
    let token = broker_token();
    let auth_on = token.is_some();
    check_bind(addr, auth_on, args.insecure_public_bind)?;
    if !addr.ip().is_loopback() && !auth_on {
        eprintln!("warning: broker on {addr} has no authentication (--insecure-public-bind)");
    }
    // Opt-in: also gate /metrics behind the token (default open for scrapers).
    let metrics_auth = std::env::var("QONTAIN_METRICS_AUTH").is_ok_and(|v| v == "1");

    // Installed before the broker exists: a SIGTERM that arrives while it
    // starts must still return its budget leases, not kill the process.
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let (local, bound, run_id, shared) = build_broker(&config, addr, token, metrics_auth).await?;
    print_banner(&config, local, &run_id, auth_on, metrics_auth);
    serve_until_stopped(bound, &mut sigterm).await?;
    if let Some(leased) = shared {
        return_leases(&leased).await;
    }
    Ok(())
}

/// The broker config at `path`, parsed and validated.
fn read_config(path: &str) -> anyhow::Result<BrokerConfig> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("cannot read broker config {path}: {e}"))?;
    BrokerConfig::parse(&raw).map_err(|e| anyhow::anyhow!("{path}: {e}"))
}

/// `QONTAIN_BROKER_TOKEN`, if set and not empty. It comes from the
/// environment, not the config file or the command line, so it does not
/// show up in logs or `ps`.
fn broker_token() -> Option<String> {
    std::env::var("QONTAIN_BROKER_TOKEN")
        .ok()
        .filter(|t| !t.is_empty())
}

/// What the broker serves, where, and how it is guarded.
fn print_banner(
    config: &BrokerConfig,
    local: SocketAddr,
    run_id: &str,
    auth_on: bool,
    metrics_auth: bool,
) {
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
}

/// Serve until SIGTERM or SIGINT, so the broker behaves as a well-mannered
/// sidecar (ECS and Kubernetes send SIGTERM on shutdown), or until serving
/// fails.
async fn serve_until_stopped(
    bound: qontain::network::broker::BoundBroker,
    sigterm: &mut tokio::signal::unix::Signal,
) -> anyhow::Result<()> {
    let serve = tokio::spawn(async move { bound.serve().await });
    tokio::select! {
        _ = tokio::signal::ctrl_c() => println!("\nInterrupted; broker shutting down"),
        _ = sigterm.recv() => println!("SIGTERM received; broker shutting down"),
        r = serve => {
            match r {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e),
                Err(e) => return Err(anyhow::anyhow!("broker task panicked: {e}")),
            }
        }
    }
    Ok(())
}

/// Give the shared budget leases back, waiting at most
/// [`LEASE_RETURN_TIMEOUT`]; unreturned leases expire on their own.
async fn return_leases(leased: &LeasedBudgets) {
    match tokio::time::timeout(LEASE_RETURN_TIMEOUT, leased.shutdown()).await {
        Ok(()) => println!("  budget leases returned"),
        Err(_) => eprintln!(
            "warning: budget leases not returned; they expire in {}s",
            LeaseOptions::default().ttl.as_secs()
        ),
    }
}

#[cfg(test)]
mod tests;
