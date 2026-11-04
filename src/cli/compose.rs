use clap::Args;
use qontain::runtime::orchestrator::Orchestrator;
use qontain::spec::ComposeSpec;

#[derive(Args)]
pub struct ComposeArgs {
    #[command(subcommand)]
    pub action: ComposeAction,
}

#[derive(clap::Subcommand)]
pub enum ComposeAction {
    /// Start all agents defined in the compose file
    Up {
        /// Path to compose file
        #[arg(short, long, default_value = "qontain-compose.yaml")]
        file: String,
        /// Run in detached mode
        #[arg(short, long, default_value_t = false)]
        detach: bool,
    },
    /// Stop all agents
    Down {
        #[arg(short, long, default_value = "qontain-compose.yaml")]
        file: String,
    },
    /// Show status of all agents in the composition
    Status {
        #[arg(short, long, default_value = "qontain-compose.yaml")]
        file: String,
    },
    /// Re-run the topology against a recorded run's responses (no live egress)
    Replay {
        /// Run ID from `qontain events --list`
        run_id: String,
        #[arg(short, long, default_value = "qontain-compose.yaml")]
        file: String,
        #[arg(short, long, default_value_t = false)]
        detach: bool,
    },
    /// Internal: run as the background supervisor for a detached compose up
    #[command(hide = true)]
    Supervise {
        #[arg(short, long, default_value = "qontain-compose.yaml")]
        file: String,
        /// Replay a recorded run instead of live egress
        #[arg(long)]
        replay: Option<String>,
    },
}

/// Spawn a detached supervisor child (`qontain compose supervise`) that
/// keeps the broker, flight recorder, and budget monitor alive after this
/// process exits. Output goes to ~/.qontain/logs/supervisor-<name>.log.
fn spawn_supervisor(file: &str, replay: Option<&str>) -> anyhow::Result<()> {
    let exe = std::env::current_exe()?;
    let file_abs = std::fs::canonicalize(file)?;

    let log_dir = qontain::runtime::logs::log_dir()?;
    let stem = file_abs
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "compose".to_string());
    let log_path = log_dir.join(format!("supervisor-{}.log", stem));
    let log_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;

    let mut cmd = std::process::Command::new(exe);
    cmd.args(["compose", "supervise", "--file"])
        .arg(&file_abs)
        .stdin(std::process::Stdio::null())
        .stdout(log_file.try_clone()?)
        .stderr(log_file);
    if let Some(run_id) = replay {
        cmd.args(["--replay", run_id]);
    }

    let child = cmd.spawn()?;
    println!(
        "Supervisor started in background (pid {}, log {})",
        child.id(),
        log_path.display()
    );
    Ok(())
}

/// Stop a running supervisor for this compose file, if any.
fn stop_supervisor(file: &str) -> anyhow::Result<bool> {
    let file_abs = std::fs::canonicalize(file).unwrap_or_else(|_| std::path::PathBuf::from(file));
    let Some(state) = qontain::state::supervisor::read(&file_abs)? else {
        return Ok(false);
    };

    let Some(pid) = qontain::state::signal_target(state.pid) else {
        qontain::state::supervisor::remove(&file_abs)?;
        return Ok(false);
    };
    if nix::sys::signal::kill(pid, None).is_ok() {
        // Alive: ask it to shut down (it stops agents and removes its state)
        let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM);
        println!(
            "Supervisor (pid {}) signalled to stop, waiting...",
            state.pid
        );

        // Wait (bounded) for the supervisor to actually finish tearing down
        // its agents and remove its state file, so a subsequent `up` or a
        // caller inspecting docker sees a clean slate rather than a race.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while std::time::Instant::now() < deadline {
            if nix::sys::signal::kill(pid, None).is_err() {
                // Process gone -> teardown complete
                let _ = qontain::state::supervisor::remove(&file_abs);
                return Ok(true);
            }
            std::thread::sleep(std::time::Duration::from_millis(300));
        }

        // Supervisor didn't exit in time: escalate to SIGKILL and clean up
        // its state so we don't leave a wedged run behind.
        eprintln!("Supervisor did not stop in 30s; sending SIGKILL");
        let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL);
        let _ = qontain::state::supervisor::remove(&file_abs);
        return Ok(true);
    }

    // Stale state file from a dead supervisor
    let _ = qontain::state::supervisor::remove(&file_abs);
    Ok(false)
}

pub async fn execute(args: ComposeArgs) -> anyhow::Result<()> {
    match args.action {
        ComposeAction::Up { file, detach } => {
            let compose = ComposeSpec::from_file(&file)?;
            println!("Starting {} agents...", compose.agents.len());

            if detach && (!mock_mode() || force_supervisor()) {
                // Governance must outlive this CLI invocation: hand the
                // whole run to a background supervisor process.
                spawn_supervisor(&file, None)?;
            } else {
                let orchestrator = Orchestrator::new().await?;
                orchestrator.up(&compose, detach).await?;
            }

            if detach {
                println!("All agents started in background");
            }
        }
        ComposeAction::Down { file } => {
            let stopped_supervisor = stop_supervisor(&file)?;
            if !stopped_supervisor {
                let compose = ComposeSpec::from_file(&file)?;
                let orchestrator = Orchestrator::new().await?;
                orchestrator.down(&compose).await?;
            }
            println!("All agents stopped");
        }
        ComposeAction::Status { file } => {
            let compose = ComposeSpec::from_file(&file)?;
            let orchestrator = Orchestrator::new().await?;
            orchestrator.status(&compose).await?;
        }
        ComposeAction::Replay {
            run_id,
            file,
            detach,
        } => {
            if detach && (!mock_mode() || force_supervisor()) {
                spawn_supervisor(&file, Some(&run_id))?;
            } else {
                let compose = ComposeSpec::from_file(&file)?;
                let orchestrator = Orchestrator::new().await?;
                orchestrator.replay(&compose, &run_id, detach).await?;
            }
        }
        ComposeAction::Supervise { file, replay } => {
            let compose = ComposeSpec::from_file(&file)?;
            let orchestrator = Orchestrator::new().await?;
            orchestrator
                .supervise(&compose, &file, replay.as_deref())
                .await?;
        }
    }
    Ok(())
}

fn mock_mode() -> bool {
    std::env::var("QONTAIN_MOCK_RUNTIME").is_ok_and(|v| v == "1")
}

/// Test hook: force the supervisor spawn path even in mock mode so the
/// detach lifecycle can be exercised end-to-end without real containers.
fn force_supervisor() -> bool {
    std::env::var("QONTAIN_FORCE_SUPERVISOR").is_ok_and(|v| v == "1")
}
