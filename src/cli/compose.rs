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
}

pub async fn execute(args: ComposeArgs) -> anyhow::Result<()> {
    match args.action {
        ComposeAction::Up { file, detach } => {
            let compose = ComposeSpec::from_file(&file)?;
            println!("Starting {} agents...", compose.agents.len());

            let orchestrator = Orchestrator::new().await?;
            orchestrator.up(&compose, detach).await?;

            if detach {
                println!("All agents started in background");
            }
        }
        ComposeAction::Down { file } => {
            let compose = ComposeSpec::from_file(&file)?;
            let orchestrator = Orchestrator::new().await?;
            orchestrator.down(&compose).await?;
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
            let compose = ComposeSpec::from_file(&file)?;
            let orchestrator = Orchestrator::new().await?;
            orchestrator.replay(&compose, &run_id, detach).await?;
        }
    }
    Ok(())
}
