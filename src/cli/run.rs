use clap::Args;
use qontain::network::broker::AgentPolicy;
use qontain::runtime::broker_session::{self, BrokerSession};
use qontain::runtime::budget_monitor::MonitoredAgent;
use qontain::runtime::orchestrator::Orchestrator;
use qontain::runtime::process::ProcessIdentity;
use qontain::runtime::signals::StopSignals;
use qontain::runtime::{Runtime, StartConfig};
use qontain::spec::agent::{PortMapping, VolumeMount, parse_port_args};
use qontain::spec::{AgentName, AgentSpec, Budget};
use std::ffi::OsString;

#[derive(Args, Debug, Clone, PartialEq, Default)]
pub struct RunArgs {
    /// Agent image to run (name:tag); not needed with --file
    #[arg(required_unless_present = "file")]
    pub image: Option<String>,

    /// Name for this agent instance: lowercase letters, digits, '-' and '_'
    #[arg(short, long)]
    pub name: Option<String>,

    /// Port mappings host:container, published on 127.0.0.1 (default: the
    /// spec's `ports`)
    #[arg(short, long)]
    pub port: Vec<String>,

    /// Environment variables KEY=VALUE
    #[arg(short, long)]
    pub env: Vec<String>,

    /// Host mounts host:container[:ro|rw] (host paths must exist)
    #[arg(short, long)]
    pub volume: Vec<String>,

    /// Most tokens the agent may use
    #[arg(long)]
    pub budget_tokens: Option<u64>,

    /// Most the agent may spend, in USD
    #[arg(long)]
    pub budget_cost: Option<f64>,

    /// Not supported yet: every agent gets its own isolated network
    #[arg(long, hide = true)]
    pub network: Option<String>,

    /// Run in the background
    #[arg(short, long, default_value_t = false)]
    pub detach: bool,

    /// Run from a Qontainfile instead of an image
    #[arg(short, long)]
    pub file: Option<String>,

    /// Grant the outbound hosts and tools an image's own spec asks for;
    /// without it such an image is refused (a Qontainfile given with
    /// --file is the operator's own and needs no grant)
    #[arg(long, default_value_t = false)]
    pub accept_image_policy: bool,
}

pub async fn execute(args: RunArgs) -> anyhow::Result<()> {
    let prepared = prepare(&args)?;
    if args.detach && !qontain::mode::mock_runtime() {
        return spawn_background_run(&args, &prepared.name).await;
    }
    print_start(&args, &prepared);

    let runtime = super::runtime().await?;
    // Installed before anything starts: until then SIGINT/SIGTERM kill the
    // process on the spot and leave the sandbox and broker behind.
    let mut signals = StopSignals::register()?;
    let (session, reset_usage) = start_broker().await?;
    let config = StartConfig {
        name: prepared.name.to_string(),
        ports: prepared.ports.clone(),
        env: args.env.clone(),
        network: None,
        broker: session.as_ref().map(BrokerSession::handle),
        reset_usage,
    };

    let mut policy = prepared.policy.clone();
    if let Some(session) = &session {
        session
            .start_mcp_servers(prepared.name.as_str(), &prepared.spec, &mut policy)
            .await?;
    }
    // Held until the policy is registered; a failed start drops it and ends
    // the broker's wait for this agent.
    let registration = session.as_ref().map(BrokerSession::expect_agent);
    let container_id = start_agent(runtime.as_ref(), &prepared, &config, &mut signals).await?;
    if let Some(session) = &session {
        register_with_broker(
            runtime.as_ref(),
            session,
            &container_id,
            &prepared.name,
            policy,
        )
        .await?;
    }
    drop(registration);
    if let (Some(_), Some(budget)) = (&session, prepared.spec.budget.clone()) {
        monitor_budget(&container_id, &prepared.name, budget).await?;
    }

    let short_id = super::text::short_id(&container_id);
    if args.detach {
        println!("Agent started in background: {short_id}");
        return Ok(());
    }
    println!("Agent running: {short_id}");
    attach_until_stopped(
        runtime.as_ref(),
        session.as_ref(),
        &container_id,
        &prepared.name,
        &mut signals,
    )
    .await
}

/// What is about to start, before anything does.
fn print_start(args: &RunArgs, prepared: &Prepared) {
    println!("Starting agent: {}", prepared.name);
    println!(
        "  Image: {}",
        args.image.as_deref().or(args.file.as_deref()).unwrap_or("")
    );
    println!("  Ports: {}", prepared.ports.join(", "));
    if let Some(grants) = &prepared.image_grants {
        println!("  Image policy (accepted): {grants}");
    }
}

/// The broker for this run and the usage file to reset once the name is
/// ours (budgets are per run, as in compose); neither with the mock runtime.
async fn start_broker() -> anyhow::Result<(Option<BrokerSession>, Option<std::path::PathBuf>)> {
    if qontain::mode::mock_runtime() {
        return Ok((None, None));
    }
    Ok((
        Some(BrokerSession::start_for_run().await?),
        Some(qontain::state::usage::UsageStore::default_path()?),
    ))
}

/// Start the agent, or stop whatever an interrupted start left behind.
async fn start_agent(
    runtime: &dyn Runtime,
    prepared: &Prepared,
    config: &StartConfig,
    signals: &mut StopSignals,
) -> anyhow::Result<String> {
    tokio::select! {
        started = runtime.start_agent(&prepared.spec, config) => started,
        signal = signals.recv() => {
            // The interrupted start may have created the agent already.
            let _ = runtime.stop_agent(prepared.name.as_str(), true, 0).await;
            Err(anyhow::anyhow!("{signal} received during startup"))
        }
    }
}

/// Register the started agent's policy, stopping the agent if the broker
/// cannot take it: an agent the broker cannot attribute must not run.
async fn register_with_broker(
    runtime: &dyn Runtime,
    session: &BrokerSession,
    container_id: &str,
    name: &AgentName,
    policy: AgentPolicy,
) -> anyhow::Result<()> {
    let registered = match runtime.agent_state(container_id) {
        Ok(state) => broker_session::register_agent_policy(session.broker(), state, policy).await,
        Err(e) => Err(e),
    };
    if let Err(e) = registered {
        let _ = runtime.stop_agent(container_id, true, 0).await;
        return Err(e.context(format!("cannot register agent {name} with the broker")));
    }
    Ok(())
}

/// Watch the agent's budget for as long as this process runs.
async fn monitor_budget(
    container_id: &str,
    name: &AgentName,
    budget: Budget,
) -> anyhow::Result<()> {
    Orchestrator::spawn_budget_monitor(vec![MonitoredAgent {
        id: container_id.to_string(),
        name: name.to_string(),
        budget,
        started_at: qontain::runtime::now_secs(),
    }])
    .await
}

/// Follow the agent until it exits or a stop signal arrives, then stop it
/// and then its MCP servers: the broker lives in this process, so the
/// agent stops with it.
async fn attach_until_stopped(
    runtime: &dyn Runtime,
    session: Option<&BrokerSession>,
    container_id: &str,
    name: &AgentName,
    signals: &mut StopSignals,
) -> anyhow::Result<()> {
    let attached = tokio::select! {
        attached = runtime.attach(container_id) => attached,
        signal = signals.recv() => {
            println!("{signal} received; stopping {name}");
            Ok(())
        }
    };
    let _ = runtime
        .stop_agent(container_id, false, AGENT_STOP_TIMEOUT_SECS)
        .await;
    if let Some(session) = session {
        session.stop_mcp_servers(None).await;
    }
    attached
}

/// The validated spec, name and ports a run starts with, and the broker
/// policy (with its credentials read) to register for it.
struct Prepared {
    spec: AgentSpec,
    name: AgentName,
    ports: Vec<String>,
    policy: AgentPolicy,
    /// What an image's own spec was granted with --accept-image-policy.
    image_grants: Option<String>,
}

/// Everything that can be checked before anything starts: the spec with
/// the command line applied (volumes, budget), the instance name, ports
/// and env.
fn prepare(args: &RunArgs) -> anyhow::Result<Prepared> {
    if args.network.is_some() {
        anyhow::bail!(
            "--network is not supported yet: every agent gets its own isolated network; \
             connect agents with compose wires"
        );
    }
    let mut spec = match (&args.file, &args.image) {
        (Some(file), _) => AgentSpec::from_file(file)?,
        (None, Some(image)) => AgentSpec::from_image(image)?,
        (None, None) => anyhow::bail!("give an IMAGE or --file"),
    };
    for volume in &args.volume {
        spec.volumes.push(local_volume(volume)?.to_string());
    }
    spec.budget = effective_budget(&spec, args)?;
    let image_grants = match (&args.file, &args.image) {
        (None, Some(image)) => image_policy(image, &spec, args.accept_image_policy)?,
        _ => None,
    };
    spec.validate_runnable()?;
    qontain::runtime::preflight(&spec)?;

    let name = match &args.name {
        Some(name) => AgentName::parse(name).map_err(|e| anyhow::anyhow!("--name: {e}"))?,
        None => generated_name(&spec.name)?,
    };
    let ports = if args.port.is_empty() {
        spec.port_args()
    } else {
        parse_port_args(&args.port)?
            .iter()
            .map(PortMapping::to_arg)
            .collect()
    };
    for env in &args.env {
        match env.split_once('=') {
            Some((key, _)) if !key.is_empty() => {}
            _ => anyhow::bail!("--env {env:?} must be KEY=VALUE"),
        }
    }
    // Credentials are read here, before anything starts: a missing secret
    // fails the run up front.
    let policy = broker_session::agent_policy(name.as_str(), &spec, &args.env)?;
    Ok(Prepared {
        spec,
        name,
        ports,
        policy,
        image_grants,
    })
}

/// An image's spec comes from whoever built it, so the outbound hosts and
/// tools it asks for are granted only with --accept-image-policy. Returns
/// what was granted.
fn image_policy(image: &str, spec: &AgentSpec, accept: bool) -> anyhow::Result<Option<String>> {
    let Some(grants) = spec.requested_grants() else {
        return Ok(None);
    };
    anyhow::ensure!(
        accept,
        "image {image} asks for {grants}. qontain does not grant an image's own policy: add \
         --accept-image-policy to grant exactly this, or run with --file and a Qontainfile \
         that sets the outbound hosts, tools and budget you want"
    );
    Ok(Some(grants))
}

/// `<spec name>-<8 hex>`, shortening the spec name to stay a valid name.
fn generated_name(spec_name: &str) -> anyhow::Result<AgentName> {
    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let keep = qontain::spec::name::MAX_AGENT_NAME_LEN - suffix.len() - 1;
    let base = spec_name
        .get(..keep.min(spec_name.len()))
        .unwrap_or(spec_name);
    AgentName::parse(&format!("{base}-{suffix}"))
}

/// A `-v` mount with its host path made absolute; the path must exist.
fn local_volume(volume: &str) -> anyhow::Result<VolumeMount> {
    let mut mount = VolumeMount::parse(volume).map_err(|e| anyhow::anyhow!("--volume: {e}"))?;
    let host = std::fs::canonicalize(&mount.host)
        .map_err(|e| anyhow::anyhow!("--volume {volume}: host path {}: {e}", mount.host))?;
    mount.host = host.to_string_lossy().into_owned();
    Ok(mount)
}

/// The spec's budget, with --budget-tokens and --budget-cost overriding it,
/// validated as a whole.
fn effective_budget(spec: &AgentSpec, args: &RunArgs) -> anyhow::Result<Option<Budget>> {
    let mut budget = spec.budget.clone();
    if args.budget_tokens.is_some() || args.budget_cost.is_some() {
        let b = budget.get_or_insert_with(Budget::default);
        if let Some(tokens) = args.budget_tokens {
            b.max_tokens = Some(tokens);
        }
        if let Some(cost) = args.budget_cost {
            b.max_cost_usd = Some(cost);
        }
    }
    if let Some(b) = &budget {
        b.validate()
            .map_err(|e| anyhow::anyhow!("{e} (from the spec or --budget-* flags)"))?;
    }
    Ok(budget)
}

/// The arguments that re-run `args` in the foreground under `name`, with
/// paths made absolute. Destructures every field, so a new `RunArgs` field
/// does not compile until it is forwarded here.
fn foreground_args(args: &RunArgs, name: &AgentName) -> anyhow::Result<Vec<OsString>> {
    let RunArgs {
        image,
        name: _,
        port,
        env,
        volume,
        budget_tokens,
        budget_cost,
        network,
        detach: _,
        file,
        accept_image_policy,
    } = args;
    let mut argv: Vec<OsString> = vec!["run".into(), "--name".into(), name.as_str().into()];
    let mut push = |flag: &str, value: String| {
        argv.push(flag.into());
        argv.push(value.into());
    };
    for p in port {
        push("--port", p.clone());
    }
    for e in env {
        push("--env", e.clone());
    }
    for v in volume {
        push("--volume", local_volume(v)?.to_string());
    }
    if let Some(tokens) = budget_tokens {
        push("--budget-tokens", tokens.to_string());
    }
    if let Some(cost) = budget_cost {
        push("--budget-cost", cost.to_string());
    }
    if let Some(network) = network {
        push("--network", network.clone());
    }
    if let Some(file) = file {
        let file =
            std::fs::canonicalize(file).map_err(|e| anyhow::anyhow!("cannot read {file}: {e}"))?;
        push("--file", file.to_string_lossy().into_owned());
    }
    if *accept_image_policy {
        argv.push("--accept-image-policy".into());
    }
    if let Some(image) = image {
        argv.push("--".into());
        argv.push(image.into());
    }
    Ok(argv)
}

/// Re-run this agent in the foreground from a background process in its own
/// process group, which holds the sandbox and broker until the agent exits
/// or is stopped. Returns once the agent is registered.
async fn spawn_background_run(args: &RunArgs, name: &AgentName) -> anyhow::Result<()> {
    let state = qontain::state::StateStore::new()?;
    // Checked before the log is opened: opening it empties it.
    let previous = state.get_agent(name.as_str())?;
    if let Some(agent) = &previous
        && ProcessIdentity::from_state(agent).is_alive()
    {
        anyhow::bail!("an agent named {name} is already running; stop it or pass another --name");
    }
    let previous_id = previous.map(|a| a.id);

    let log_path = qontain::runtime::logs::log_dir()?.join(format!("run-{name}.log"));
    let mut child = super::background::spawn(&foreground_args(args, name)?, &log_path)?;
    println!("Starting agent in background: {name}");

    let id = super::background::wait_until_ready(
        &mut child,
        &log_path,
        BACKGROUND_START_TIMEOUT,
        "agent",
        || {
            Ok(state
                .get_agent(name.as_str())?
                .map(|a| a.id)
                .filter(|id| previous_id.as_ref() != Some(id)))
        },
    )
    .await?;
    println!(
        "Agent started in background: {} (supervisor pid {}, log {})",
        super::text::short_id(&id),
        child.id(),
        log_path.display()
    );
    Ok(())
}

/// Seconds a foreground agent gets to stop when qontain exits.
const AGENT_STOP_TIMEOUT_SECS: u64 = 3;

/// Covers a first-time image pull.
const BACKGROUND_START_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

#[cfg(test)]
mod tests;
