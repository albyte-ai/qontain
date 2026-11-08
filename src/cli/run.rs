use clap::Args;
use qontain::network::broker::AgentPolicy;
use qontain::runtime::StartConfig;
use qontain::runtime::broker_session::{self, BrokerSession};
use qontain::runtime::budget_monitor::MonitoredAgent;
use qontain::runtime::orchestrator::Orchestrator;
use qontain::runtime::signals::StopSignals;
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

    /// Token budget limit
    #[arg(long)]
    pub budget_tokens: Option<u64>,

    /// Cost budget limit (USD)
    #[arg(long)]
    pub budget_cost: Option<f64>,

    /// Not supported yet: every agent gets its own isolated network
    #[arg(long, hide = true)]
    pub network: Option<String>,

    /// Run in detached mode
    #[arg(short, long, default_value_t = false)]
    pub detach: bool,

    /// Run from a Qontainfile instead of an image
    #[arg(short, long)]
    pub file: Option<String>,

    /// Grant an image the outbound hosts and tools its own spec asks for.
    /// Without it, an image asking for any is refused; a Qontainfile
    /// passed with --file is the operator's own and needs no flag
    #[arg(long, default_value_t = false)]
    pub accept_image_policy: bool,
}

pub async fn execute(args: RunArgs) -> anyhow::Result<()> {
    let prepared = prepare(&args)?;
    let instance_name = prepared.name.as_str();

    if args.detach && !qontain::mode::mock_runtime() {
        return spawn_background_run(&args, &prepared.name).await;
    }
    let spec = &prepared.spec;

    println!("Starting agent: {instance_name}");
    println!(
        "  Image: {}",
        args.image.as_deref().or(args.file.as_deref()).unwrap_or("")
    );
    println!("  Ports: {:?}", prepared.ports);
    if let Some(grants) = &prepared.image_grants {
        println!("  Image policy (accepted): {grants}");
    }

    let runtime = super::runtime().await?;
    // Installed before anything starts: until then SIGINT/SIGTERM kill the
    // process on the spot and leave the sandbox and broker behind.
    let mut signals = StopSignals::register()?;
    let (session, reset_usage) = if qontain::mode::mock_runtime() {
        (None, None)
    } else {
        // Budgets are per run, as in compose: reset once the name is ours.
        (
            Some(BrokerSession::start_for_run().await?),
            Some(qontain::state::usage::UsageStore::default_path()?),
        )
    };

    let config = StartConfig {
        name: instance_name.to_string(),
        ports: prepared.ports.clone(),
        env: args.env.clone(),
        network: None,
        broker: session.as_ref().map(BrokerSession::handle),
        reset_usage,
    };

    // Held until the policy is registered; a failed start drops it and ends
    // the broker's wait for this agent.
    let registration = session.as_ref().map(BrokerSession::expect_agent);
    let started = tokio::select! {
        started = runtime.start_agent(spec, &config) => started,
        signal = signals.recv() => {
            // The interrupted start may have created the agent already.
            let _ = runtime.stop_agent(instance_name, true, 0).await;
            Err(anyhow::anyhow!("{signal} received during startup"))
        }
    };
    let container_id = started?;

    if let Some(session) = &session {
        let registered = match runtime.agent_state(&container_id) {
            Ok(state) => {
                broker_session::register_agent_policy(
                    session.broker(),
                    state,
                    prepared.policy.clone(),
                )
                .await
            }
            Err(e) => Err(e),
        };
        if let Err(e) = registered {
            // An agent the broker cannot attribute must not run.
            let _ = runtime.stop_agent(&container_id, true, 0).await;
            return Err(e.context(format!(
                "cannot register agent {instance_name} with the broker"
            )));
        }
    }
    drop(registration);
    if let (Some(_), Some(budget)) = (&session, spec.budget.clone()) {
        Orchestrator::spawn_budget_monitor(vec![MonitoredAgent {
            id: container_id.clone(),
            name: instance_name.to_string(),
            budget,
            started_at: qontain::runtime::now_secs(),
        }])
        .await?;
    }

    let short_id = &container_id[..container_id.len().min(12)];
    if args.detach {
        println!("Agent started in background: {short_id}");
    } else {
        println!("Agent running: {short_id}");
        let attached = tokio::select! {
            attached = runtime.attach(&container_id) => attached,
            signal = signals.recv() => {
                println!("{signal} received; stopping {instance_name}");
                Ok(())
            }
        };
        // The broker lives in this process, so the agent stops with it.
        let _ = runtime.stop_agent(&container_id, false, 3).await;
        attached?;
    }

    Ok(())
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
        let b = budget.get_or_insert_with(|| Budget {
            max_tokens: None,
            max_cost_usd: None,
            max_duration_secs: None,
            max_tool_calls: None,
            max_concurrent_requests: None,
            on_exceed: Default::default(),
        });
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
        let file = std::fs::canonicalize(file)?;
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
    let log_path = qontain::runtime::logs::log_dir()?.join(format!("run-{name}.log"));
    let mut child = super::background::spawn(&foreground_args(args, name)?, &log_path)?;
    println!("Starting agent in background: {name}");

    let state = qontain::state::StateStore::new()?;
    super::background::wait_until_ready(
        &mut child,
        &log_path,
        BACKGROUND_START_TIMEOUT,
        "agent",
        || Ok(state.get_agent(name.as_str())?.is_some()),
    )
    .await?;
    let id = state
        .get_agent(name.as_str())?
        .map(|a| a.id)
        .unwrap_or_default();
    println!(
        "Agent started in background: {} (supervisor pid {}, log {})",
        &id[..id.len().min(12)],
        child.id(),
        log_path.display()
    );
    Ok(())
}

/// Covers a first-time image pull.
const BACKGROUND_START_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct RunCli {
        #[command(subcommand)]
        command: Sub,
    }

    #[derive(clap::Subcommand)]
    enum Sub {
        Run(RunArgs),
    }

    fn parse(argv: &[OsString]) -> RunArgs {
        let mut full: Vec<OsString> = vec!["qontain".into()];
        full.extend(argv.iter().cloned());
        let Sub::Run(args) = RunCli::try_parse_from(full).unwrap().command;
        args
    }

    #[test]
    fn foreground_args_round_trip_every_field() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("Qontainfile.yaml");
        std::fs::write(&file, "").unwrap();
        let canonical = std::fs::canonicalize(dir.path()).unwrap();
        let args = RunArgs {
            image: Some("worker:1".into()),
            name: Some("ignored".into()),
            port: vec!["8080:80".into(), "9090:90".into()],
            env: vec!["A=1".into(), "B=x=y".into()],
            volume: vec![format!("{}:/data:ro", dir.path().display())],
            budget_tokens: Some(100),
            budget_cost: Some(0.5),
            network: Some("net".into()),
            detach: true,
            file: Some(file.to_string_lossy().into_owned()),
            accept_image_policy: true,
        };
        let name = AgentName::parse("worker-abc").unwrap();
        let rerun = parse(&foreground_args(&args, &name).unwrap());
        assert_eq!(
            rerun,
            RunArgs {
                name: Some("worker-abc".into()),
                detach: false,
                volume: vec![format!("{}:/data:ro", canonical.display())],
                file: Some(
                    canonical
                        .join("Qontainfile.yaml")
                        .to_string_lossy()
                        .into_owned()
                ),
                ..args
            }
        );
    }

    #[test]
    fn an_image_that_looks_like_a_flag_stays_positional() {
        let args = RunArgs {
            image: Some("-x".into()),
            ..Default::default()
        };
        let name = AgentName::parse("w").unwrap();
        assert_eq!(
            parse(&foreground_args(&args, &name).unwrap())
                .image
                .as_deref(),
            Some("-x")
        );
    }

    fn spec_with(yaml_tail: &str) -> AgentSpec {
        AgentSpec::parse(&format!(
            "name: a\nversion: \"1\"\nruntime:\n  base: alpine:3.22\nmodel: none\nentrypoint: run.sh\n{yaml_tail}"
        ))
        .unwrap()
    }

    fn flags(tokens: Option<u64>, cost: Option<f64>) -> RunArgs {
        RunArgs {
            budget_tokens: tokens,
            budget_cost: cost,
            ..Default::default()
        }
    }

    #[test]
    fn cli_budget_flags_override_the_qontainfile() {
        let spec = spec_with("budget:\n  max_tokens: 5\n  max_tool_calls: 3\n");
        let budget = effective_budget(&spec, &flags(Some(100), Some(0.5)))
            .unwrap()
            .unwrap();
        assert_eq!(budget.max_tokens, Some(100));
        assert_eq!(budget.max_cost_usd, Some(0.5));
        assert_eq!(budget.max_tool_calls, Some(3));

        assert!(
            effective_budget(&spec_with(""), &flags(None, None))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn cli_budget_flags_are_validated() {
        let spec = spec_with("");
        for args in [
            flags(Some(0), None),
            flags(None, Some(f64::NAN)),
            flags(None, Some(f64::INFINITY)),
            flags(None, Some(0.0)),
            flags(None, Some(-1.0)),
        ] {
            assert!(effective_budget(&spec, &args).is_err());
        }
    }

    #[test]
    fn generated_names_stay_valid() {
        let long = "a".repeat(63);
        let name = generated_name(&long).unwrap();
        assert_eq!(name.as_str().len(), 63);
        assert!(
            generated_name("short")
                .unwrap()
                .as_str()
                .starts_with("short-")
        );
    }

    #[test]
    fn an_image_asking_for_hosts_or_tools_needs_the_operators_grant() {
        let spec = spec_with(
            "tools: [search]\npermissions:\n  network:\n    outbound: [api.anthropic.com]\n\
             budget:\n  max_tokens: 1000\n",
        );
        let err = image_policy("researcher:0.1", &spec, false)
            .unwrap_err()
            .to_string();
        for needle in [
            "researcher:0.1",
            "[api.anthropic.com]",
            "tools [search]",
            "max_tokens=1000",
            "--accept-image-policy",
            "--file",
        ] {
            assert!(err.contains(needle), "{needle}: {err}");
        }
        let granted = image_policy("researcher:0.1", &spec, true)
            .unwrap()
            .unwrap();
        assert!(granted.contains("api.anthropic.com"), "{granted}");

        let tools_only = spec_with("tools: [search]\n");
        assert!(image_policy("t:1", &tools_only, false).is_err());
        let asks_nothing = spec_with("budget:\n  max_tokens: 5\n");
        assert_eq!(image_policy("quiet:1", &asks_nothing, false).unwrap(), None);
    }

    #[test]
    fn allowed_tools_merge_tools_and_tools_allowed() {
        let spec =
            spec_with("tools: [search, fetch]\npermissions:\n  tools_allowed: [fetch, calc]\n");
        assert_eq!(spec.broker_tools(), vec!["search", "fetch", "calc"]);
    }
}
