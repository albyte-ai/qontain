use super::supervisors::{self, Stopped};
use clap::Args;
use qontain::network::broker::ReplayMode;
use qontain::runtime::orchestrator::Orchestrator;
use qontain::spec::ComposeSpec;
use qontain::spec::agent::PortMapping;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The compose file used when none is given.
pub const DEFAULT_COMPOSE_FILE: &str = "qontain-compose.yaml";

#[derive(Args)]
pub struct ComposeArgs {
    #[command(subcommand)]
    pub action: ComposeAction,
}

#[derive(clap::Subcommand)]
pub enum ComposeAction {
    /// Start every agent in the compose file
    Up {
        /// Path to the compose file
        #[arg(short, long, default_value = DEFAULT_COMPOSE_FILE)]
        file: String,
        /// Run in the background
        #[arg(short, long, default_value_t = false)]
        detach: bool,
    },
    /// Stop every agent in the compose file
    Down {
        /// Path to the compose file
        #[arg(short, long, default_value = DEFAULT_COMPOSE_FILE)]
        file: String,
    },
    /// Show the status of every agent in the compose file
    Status {
        /// Path to the compose file
        #[arg(short, long, default_value = DEFAULT_COMPOSE_FILE)]
        file: String,
        /// Output as JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Re-run the topology against a recorded run's responses (no live egress)
    Replay {
        /// Run ID from `qontain events --list`
        run_id: String,
        /// Path to the compose file
        #[arg(short, long, default_value = DEFAULT_COMPOSE_FILE)]
        file: String,
        /// Run in the background
        #[arg(short, long, default_value_t = false)]
        detach: bool,
        /// Answer each target's recorded responses in order, whatever the
        /// request; by default a request that differs from the recording
        /// is refused (409) and recorded as a replay_divergence
        #[arg(long, default_value_t = false)]
        loose: bool,
    },
    /// Internal: run as the background supervisor for a detached compose up
    #[command(hide = true)]
    Supervise {
        #[arg(short, long, default_value = DEFAULT_COMPOSE_FILE)]
        file: String,
        /// Replay a recorded run instead of live egress
        #[arg(long)]
        replay: Option<String>,
        /// Loose replay (see `compose replay --loose`)
        #[arg(long, default_value_t = false, requires = "replay")]
        loose: bool,
    },
}

/// How long `compose down` waits for the supervisor to tear down its agents
/// before SIGKILLing it.
const SUPERVISOR_STOP_GRACE: Duration = Duration::from_secs(30);

/// Covers first-time image pulls for every agent.
const SUPERVISOR_START_TIMEOUT: Duration = Duration::from_secs(600);

/// Where a compose file's supervisor writes its output: named by a stable
/// hash of the file's canonical path, so two `qontain-compose.yaml` files
/// in different directories never share a log.
fn supervisor_log(file_abs: &Path) -> anyhow::Result<PathBuf> {
    let stem = file_abs
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "compose".to_string());
    let stem: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let hash = qontain::state::paths::stable_hash(file_abs.as_os_str().as_encoded_bytes());
    Ok(qontain::runtime::logs::log_dir()?.join(format!("supervisor-{stem}-{hash:016x}.log")))
}

/// Start a detached supervisor (`qontain compose supervise`) that keeps the
/// broker, flight recorder and budget monitor alive after this process
/// exits, and wait until it reports every agent started.
async fn spawn_supervisor(file: &str, replay: Option<(&str, ReplayMode)>) -> anyhow::Result<()> {
    let file_abs =
        std::fs::canonicalize(file).map_err(|e| anyhow::anyhow!("cannot read {file}: {e}"))?;
    if let Some(existing) = qontain::state::supervisor::read(&file_abs)?
        && supervisors::is_alive(existing.pid)
    {
        anyhow::bail!(
            "a supervisor for {} is already running (pid {}); run `qontain compose down` first",
            file_abs.display(),
            existing.pid
        );
    }

    let log_path = supervisor_log(&file_abs)?;
    let mut args: Vec<std::ffi::OsString> = vec![
        "compose".into(),
        "supervise".into(),
        "--file".into(),
        file_abs.clone().into(),
    ];
    if let Some((run_id, mode)) = replay {
        args.extend(["--replay".into(), run_id.into()]);
        if mode == ReplayMode::Loose {
            args.push("--loose".into());
        }
    }
    let mut child = super::background::spawn(&args, &log_path)?;
    let pid = child.id();
    println!(
        "Supervisor started in background (pid {pid}, log {})",
        log_path.display()
    );

    let running_line = format!("Supervisor running (pid {pid})");
    super::background::wait_until_ready(
        &mut child,
        &log_path,
        SUPERVISOR_START_TIMEOUT,
        "supervisor",
        || {
            let written =
                qontain::state::supervisor::read(&file_abs)?.is_some_and(|s| s.pid == pid);
            Ok(
                (written || super::background::log_contains(&log_path, &running_line))
                    .then_some(()),
            )
        },
    )
    .await
}

pub async fn execute(args: ComposeArgs) -> anyhow::Result<()> {
    let detached_supervisor =
        || !qontain::mode::mock_runtime() || qontain::mode::force_supervisor();
    match args.action {
        ComposeAction::Up { file, detach } => {
            let compose = ComposeSpec::from_file(&file)?;
            println!("Starting {} agents...", compose.agents.len());

            if detach && detached_supervisor() {
                // Governance must outlive this CLI invocation: hand the
                // whole run to a background supervisor process.
                spawn_supervisor(&file, None).await?;
            } else {
                let orchestrator = Orchestrator::new().await?;
                orchestrator.up(&compose, detach).await?;
            }

            if detach {
                println!("All agents started in background");
            }
        }
        ComposeAction::Down { file } => down(&file).await?,
        ComposeAction::Status { file, json } => {
            let compose = ComposeSpec::from_file(&file)?;
            status(&compose, json).await?;
        }
        ComposeAction::Replay {
            run_id,
            file,
            detach,
            loose,
        } => {
            let compose = ComposeSpec::from_file(&file)?;
            qontain::state::events::EventLog::read(&run_id)?;
            let mode = replay_mode(loose);
            if detach && detached_supervisor() {
                spawn_supervisor(&file, Some((&run_id, mode))).await?;
            } else {
                let orchestrator = Orchestrator::new().await?;
                orchestrator.replay(&compose, &run_id, mode, detach).await?;
            }
        }
        ComposeAction::Supervise {
            file,
            replay,
            loose,
        } => {
            let compose = ComposeSpec::from_file(&file)?;
            let orchestrator = Orchestrator::new().await?;
            orchestrator
                .supervise(&compose, &file, replay.as_deref(), replay_mode(loose))
                .await?;
        }
    }
    Ok(())
}

fn replay_mode(loose: bool) -> ReplayMode {
    if loose {
        ReplayMode::Loose
    } else {
        ReplayMode::Strict
    }
}

/// Stop the supervisor, if any; stop the agents directly when there is none
/// or it had to be SIGKILLed; then check that nothing survived.
async fn down(file: &str) -> anyhow::Result<()> {
    let file_abs = std::fs::canonicalize(file).unwrap_or_else(|_| PathBuf::from(file));
    let stopped = match qontain::state::supervisor::read(&file_abs)? {
        Some(sup) => {
            if supervisors::is_alive(sup.pid) {
                println!("Stopping supervisor (pid {})...", sup.pid);
            }
            supervisors::stop_all(&[sup.pid], SUPERVISOR_STOP_GRACE).await[0].1
        }
        None => Stopped::NotRunning,
    };
    match stopped {
        Stopped::Exited | Stopped::NotRunning => {}
        Stopped::NotPermitted => anyhow::bail!(
            "cannot signal the supervisor for {}: it runs as another user; run \
             `qontain compose down` as that user or with sudo",
            file_abs.display()
        ),
        Stopped::Killed => eprintln!(
            "warning: supervisor did not stop within {}s and was killed; stopping its agents directly",
            SUPERVISOR_STOP_GRACE.as_secs()
        ),
        Stopped::Survived => anyhow::bail!(
            "the supervisor for {} survived SIGKILL; its agents may still be running",
            file_abs.display()
        ),
    }
    if stopped != Stopped::Survived {
        let _ = qontain::state::supervisor::remove(&file_abs);
    }

    let compose = match ComposeSpec::from_file(file) {
        Ok(compose) => compose,
        Err(_) if stopped == Stopped::Exited => {
            println!("All agents stopped");
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    if stopped != Stopped::Exited {
        Orchestrator::new().await?.down(&compose).await?;
    }

    let running = super::runtime().await?.list_agents(false).await?;
    let survivors: Vec<&str> = running
        .iter()
        .filter(|a| a.status == "running" && compose.agents.contains_key(&a.name))
        .map(|a| a.name.as_str())
        .collect();
    if !survivors.is_empty() {
        anyhow::bail!(
            "these agents are still running: {}; try `qontain stop --force <agent>` or `qontain kill-all`",
            survivors.join(", ")
        );
    }
    println!("All agents stopped");
    Ok(())
}

#[derive(serde::Serialize)]
struct StatusRow<'a> {
    agent: &'a str,
    status: &'static str,
    ports: Vec<String>,
    image: &'a str,
}

async fn status(compose: &ComposeSpec, json: bool) -> anyhow::Result<()> {
    let running = super::runtime().await?.list_agents(false).await?;
    let rows: Vec<StatusRow> = compose
        .agents
        .iter()
        .map(|(name, service)| StatusRow {
            agent: name,
            status: if running
                .iter()
                .any(|a| a.name == *name && a.status == "running")
            {
                "running"
            } else {
                "stopped"
            },
            ports: service
                .ports
                .iter()
                .filter_map(|p| PortMapping::parse(p).ok())
                .map(|p| p.to_arg())
                .collect(),
            image: service.image.as_deref().unwrap_or_default(),
        })
        .collect();

    if json {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }
    println!(
        "{:<20} {:<10} {:<15} {:<20}",
        "AGENT", "STATUS", "PORTS", "IMAGE"
    );
    for row in rows {
        println!(
            "{:<20} {:<10} {:<15} {:<20}",
            row.agent,
            row.status,
            row.ports.join(", "),
            row.image
        );
    }
    Ok(())
}
