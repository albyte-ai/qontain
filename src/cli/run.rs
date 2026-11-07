use clap::Args;
use qontain::network::broker::AgentPolicy;
use qontain::runtime::container::{BrokerHandle, Runtime, StartConfig};
use qontain::runtime::orchestrator::Orchestrator;
use qontain::spec::{AgentSpec, Budget};

#[derive(Args)]
pub struct RunArgs {
    /// Agent image to run (name:tag or image ID)
    pub image: String,

    /// Name for this agent instance
    #[arg(short, long)]
    pub name: Option<String>,

    /// Port mappings (host:container)
    #[arg(short, long)]
    pub port: Vec<String>,

    /// Environment variables
    #[arg(short, long)]
    pub env: Vec<String>,

    /// Token budget limit
    #[arg(long)]
    pub budget_tokens: Option<u64>,

    /// Cost budget limit (USD)
    #[arg(long)]
    pub budget_cost: Option<f64>,

    /// Network to connect to
    #[arg(long)]
    pub network: Option<String>,

    /// Run in detached mode
    #[arg(short, long, default_value_t = false)]
    pub detach: bool,

    /// Override Qontainfile path (run from source instead of image)
    #[arg(short, long)]
    pub file: Option<String>,
}

pub async fn execute(args: RunArgs, runtime: &dyn Runtime) -> anyhow::Result<()> {
    let spec = if let Some(file) = &args.file {
        AgentSpec::from_file(file)?
    } else {
        AgentSpec::from_image(&args.image)?
    };

    let instance_name = args
        .name
        .clone()
        .unwrap_or_else(|| format!("{}-{}", spec.name, &uuid::Uuid::new_v4().to_string()[..8]));

    if args.detach && needs_background_supervisor() {
        return spawn_background_run(&args, &instance_name);
    }

    println!("Starting agent: {}", instance_name);
    println!("  Image: {}", args.image);
    println!("  Ports: {:?}", args.port);

    let budget = effective_budget(&spec, &args);
    let mock = std::env::var("QONTAIN_MOCK_RUNTIME").is_ok_and(|v| v == "1");
    let broker = if mock {
        None
    } else {
        // Budgets are per run, as in compose.
        qontain::state::usage::UsageStore::new()?.reset(&instance_name)?;
        let (broker, port) = Orchestrator::start_run_broker().await?;
        Orchestrator::prepare_agent_broker(&broker, &instance_name, &spec).await?;
        Some((broker, port))
    };

    let config = StartConfig {
        name: instance_name.clone(),
        ports: args.port.clone(),
        env: args.env.clone(),
        network: args.network.clone(),
        detach: args.detach,
        broker_port: broker.as_ref().map(|(_, port)| *port),
        broker: broker.as_ref().map(|(b, _)| BrokerHandle(b.clone())),
    };

    let container_id = runtime.start_agent(&spec, &config).await?;

    if let Some((broker, _)) = &broker {
        let state = qontain::state::StateStore::new()?;
        Orchestrator::register_agent_policy(
            broker,
            state.get_agent(&container_id)?,
            AgentPolicy {
                agent_name: instance_name.clone(),
                source_ips: vec![],
                allowed_hosts: spec.permissions.network.outbound.clone(),
                budget: budget.clone(),
                tools_allowed: allowed_tools(&spec),
            },
        )
        .await;
        if let Some(budget) = budget {
            Orchestrator::spawn_budget_monitor(vec![(
                container_id.clone(),
                instance_name.clone(),
                budget,
                Orchestrator::now_secs(),
            )])?;
        }
    }

    let short_id = &container_id[..container_id.len().min(12)];
    if config.detach {
        println!("Agent started in background: {}", short_id);
    } else {
        println!("Agent running: {}", short_id);
        let attached = runtime.attach(&container_id).await;
        // The broker lives in this process, so the agent stops with it.
        let _ = runtime.stop_agent(&container_id, false, 3).await;
        attached?;
    }

    Ok(())
}

/// The Qontainfile's budget, with --budget-tokens and --budget-cost
/// overriding it.
fn effective_budget(spec: &AgentSpec, args: &RunArgs) -> Option<Budget> {
    let mut budget = spec.budget.clone();
    if args.budget_tokens.is_some() || args.budget_cost.is_some() {
        let b = budget.get_or_insert_with(|| Budget {
            max_tokens: None,
            max_cost_usd: None,
            max_duration_secs: None,
            max_tool_calls: None,
            on_exceed: Default::default(),
        });
        if let Some(tokens) = args.budget_tokens {
            b.max_tokens = Some(tokens);
        }
        if let Some(cost) = args.budget_cost {
            b.max_cost_usd = Some(cost);
        }
    }
    budget
}

fn allowed_tools(spec: &AgentSpec) -> Vec<String> {
    let mut tools = spec.tools.clone();
    for tool in &spec.permissions.tools_allowed {
        if !tools.contains(tool) {
            tools.push(tool.clone());
        }
    }
    tools
}

/// A detached agent needs a background qontain process to hold its broker,
/// and for native and microVM agents also the sandbox, which is torn down
/// when the process holding it exits.
fn needs_background_supervisor() -> bool {
    !std::env::var("QONTAIN_MOCK_RUNTIME").is_ok_and(|v| v == "1")
}

fn foreground_args(args: &RunArgs, instance_name: &str) -> anyhow::Result<Vec<String>> {
    let mut argv = vec![
        "run".to_string(),
        args.image.clone(),
        "--name".to_string(),
        instance_name.to_string(),
    ];
    for port in &args.port {
        argv.extend(["--port".to_string(), port.clone()]);
    }
    for env in &args.env {
        argv.extend(["--env".to_string(), env.clone()]);
    }
    if let Some(tokens) = args.budget_tokens {
        argv.extend(["--budget-tokens".to_string(), tokens.to_string()]);
    }
    if let Some(cost) = args.budget_cost {
        argv.extend(["--budget-cost".to_string(), cost.to_string()]);
    }
    if let Some(network) = &args.network {
        argv.extend(["--network".to_string(), network.clone()]);
    }
    if let Some(file) = &args.file {
        let file = std::fs::canonicalize(file)?;
        argv.extend(["--file".to_string(), file.to_string_lossy().into_owned()]);
    }
    Ok(argv)
}

/// Re-run this agent in the foreground from a background process in its own
/// process group, which holds the sandbox until the agent exits or is
/// stopped. Returns once the agent is registered.
fn spawn_background_run(args: &RunArgs, instance_name: &str) -> anyhow::Result<()> {
    use std::os::unix::process::CommandExt;

    let log_path = qontain::runtime::logs::log_dir()?.join(format!("run-{instance_name}.log"));
    let log = std::fs::File::create(&log_path)?;
    let mut child = std::process::Command::new(std::env::current_exe()?)
        .args(foreground_args(args, instance_name)?)
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .process_group(0)
        .spawn()?;
    println!("Starting agent in background: {instance_name}");

    let state = qontain::state::StateStore::new()?;
    let deadline = std::time::Instant::now() + BACKGROUND_START_TIMEOUT;
    while std::time::Instant::now() < deadline {
        if let Some(agent) = state.get_agent(instance_name)? {
            println!(
                "Agent started in background: {} (supervisor pid {}, log {})",
                &agent.id[..agent.id.len().min(12)],
                child.id(),
                log_path.display()
            );
            return Ok(());
        }
        if let Some(status) = child.try_wait()? {
            let log = std::fs::read_to_string(&log_path).unwrap_or_default();
            anyhow::bail!("agent exited during startup ({status}):\n{log}");
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    anyhow::bail!(
        "agent did not start within {}s; see {}",
        BACKGROUND_START_TIMEOUT.as_secs(),
        log_path.display()
    )
}

/// Covers a first-time image pull.
const BACKGROUND_START_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

#[cfg(test)]
mod tests {
    use super::*;

    fn args() -> RunArgs {
        RunArgs {
            image: "worker:1".into(),
            name: None,
            port: vec!["8080:80".into()],
            env: vec!["A=1".into(), "B=2".into()],
            budget_tokens: Some(100),
            budget_cost: Some(0.5),
            network: Some("net".into()),
            detach: true,
            file: None,
        }
    }

    #[test]
    fn every_live_detached_agent_needs_a_background_holder() {
        let mock = std::env::var("QONTAIN_MOCK_RUNTIME").is_ok_and(|v| v == "1");
        assert_eq!(needs_background_supervisor(), !mock);
    }

    #[test]
    fn foreground_args_drop_detach_and_pin_the_name() {
        let argv = foreground_args(&args(), "worker-abc").unwrap();
        assert_eq!(
            argv,
            [
                "run",
                "worker:1",
                "--name",
                "worker-abc",
                "--port",
                "8080:80",
                "--env",
                "A=1",
                "--env",
                "B=2",
                "--budget-tokens",
                "100",
                "--budget-cost",
                "0.5",
                "--network",
                "net",
            ]
        );
    }

    #[test]
    fn foreground_args_make_the_qontainfile_path_absolute() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("Qontainfile.yaml");
        std::fs::write(&file, "").unwrap();
        let mut a = args();
        a.file = Some(file.to_string_lossy().into_owned());
        let argv = foreground_args(&a, "w").unwrap();
        assert_eq!(argv[argv.len() - 2], "--file");
        assert!(std::path::Path::new(argv.last().unwrap()).is_absolute());
    }

    fn spec_with(yaml_tail: &str) -> AgentSpec {
        AgentSpec::parse(&format!(
            "name: a\nversion: \"1\"\nruntime:\n  base: alpine:3.22\nmodel: none\nentrypoint: run.sh\n{yaml_tail}"
        ))
        .unwrap()
    }

    #[test]
    fn cli_budget_flags_override_the_qontainfile() {
        let spec = spec_with("budget:\n  max_tokens: 5\n  max_tool_calls: 3\n");
        let budget = effective_budget(&spec, &args()).unwrap();
        assert_eq!(budget.max_tokens, Some(100));
        assert_eq!(budget.max_cost_usd, Some(0.5));
        assert_eq!(budget.max_tool_calls, Some(3));

        let mut no_flags = args();
        no_flags.budget_tokens = None;
        no_flags.budget_cost = None;
        assert!(effective_budget(&spec_with(""), &no_flags).is_none());
        assert_eq!(
            effective_budget(&spec_with(""), &args())
                .unwrap()
                .max_tokens,
            Some(100)
        );
    }

    #[test]
    fn allowed_tools_merge_tools_and_tools_allowed() {
        let spec =
            spec_with("tools: [search, fetch]\npermissions:\n  tools_allowed: [fetch, calc]\n");
        assert_eq!(allowed_tools(&spec), vec!["search", "fetch", "calc"]);
    }
}
