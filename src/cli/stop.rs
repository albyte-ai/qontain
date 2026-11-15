use clap::Args;
use qontain::runtime::Runtime;

#[derive(Args)]
pub struct StopArgs {
    /// Agent name or ID
    pub agent: String,

    /// Kill the agent immediately
    #[arg(short, long, default_value_t = false)]
    pub force: bool,

    /// Seconds to wait for the agent to stop before killing it
    #[arg(short, long, default_value_t = 10)]
    pub timeout: u64,
}

pub async fn execute(args: StopArgs, runtime: &dyn Runtime) -> anyhow::Result<()> {
    runtime
        .stop_agent(&args.agent, args.force, args.timeout)
        .await?;
    println!("Agent stopped: {}", args.agent);
    Ok(())
}
