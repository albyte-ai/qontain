use super::text::sanitize;
use clap::Args;
use qontain::runtime::container::Runtime;

#[derive(Args)]
pub struct PsArgs {
    /// Show all agents (including stopped)
    #[arg(short, long, default_value_t = false)]
    pub all: bool,

    /// Output as JSON
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

pub async fn execute(args: PsArgs, runtime: &dyn Runtime) -> anyhow::Result<()> {
    let agents: Vec<_> = runtime
        .list_agents(args.all)
        .await?
        .into_iter()
        .filter(|a| args.all || a.status == "running")
        .collect();

    if args.json {
        println!("{}", serde_json::to_string_pretty(&agents)?);
        return Ok(());
    }

    if agents.is_empty() {
        println!(
            "{}",
            if args.all {
                "No agents"
            } else {
                "No running agents"
            }
        );
        return Ok(());
    }

    println!(
        "{}",
        qontain::runtime::container::AgentInstance::table_header()
    );
    for agent in agents {
        println!("{}", sanitize(&agent.format_table_row()));
    }
    Ok(())
}
