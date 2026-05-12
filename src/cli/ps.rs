use clap::Args;
use qontain::runtime::container::Runtime;

#[derive(Args)]
pub struct PsArgs {
    /// Show all agents (including stopped)
    #[arg(short, long, default_value_t = false)]
    pub all: bool,
}

pub async fn execute(args: PsArgs, runtime: &dyn Runtime) -> anyhow::Result<()> {
    let agents = runtime.list_agents(args.all).await?;

    if agents.is_empty() {
        println!("No running agents");
        return Ok(());
    }

    println!(
        "{}",
        qontain::runtime::container::AgentInstance::table_header()
    );

    for agent in agents {
        println!("{}", agent.format_table_row());
    }

    Ok(())
}
