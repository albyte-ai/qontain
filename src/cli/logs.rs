use clap::Args;
use qontain::runtime::container::Runtime;

#[derive(Args)]
pub struct LogsArgs {
    /// Agent name or ID
    pub agent: String,

    /// Follow log output
    #[arg(short, long, default_value_t = false)]
    pub follow: bool,

    /// Number of lines to show from the end
    #[arg(short = 'n', long, default_value = "100")]
    pub tail: String,

    /// Show only port communication logs
    #[arg(long, default_value_t = false)]
    pub ports_only: bool,
}

pub async fn execute(args: LogsArgs, runtime: &dyn Runtime) -> anyhow::Result<()> {
    runtime
        .logs(&args.agent, args.follow, &args.tail, args.ports_only)
        .await
}
