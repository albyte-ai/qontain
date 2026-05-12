use clap::Args;
use qontain::runtime::container::Runtime;

#[derive(Args)]
pub struct InspectArgs {
    /// Agent name or ID
    pub agent: String,

    /// Show network traffic details
    #[arg(long, default_value_t = false)]
    pub network: bool,

    /// Show token/cost usage
    #[arg(long, default_value_t = false)]
    pub usage: bool,

    /// Show tool call history
    #[arg(long, default_value_t = false)]
    pub tools: bool,

    /// Output as JSON
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

pub async fn execute(args: InspectArgs, runtime: &dyn Runtime) -> anyhow::Result<()> {
    let info = runtime.inspect(&args.agent).await?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&info)?);
        return Ok(());
    }

    println!("{}", info.format_summary());
    println!();

    if args.network || (!args.usage && !args.tools) {
        println!("{}", info.format_network());
        println!();
    }

    if args.usage || (!args.network && !args.tools) {
        println!("{}", info.format_usage());
        println!();
    }

    if args.tools || (!args.network && !args.usage) {
        println!("{}", info.format_tool_calls());
    }

    Ok(())
}
