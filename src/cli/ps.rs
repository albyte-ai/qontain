use super::text::{sanitize, short_id};
use clap::Args;
use qontain::runtime::{AgentInstance, PortInfo, Runtime};

#[derive(Args)]
pub struct PsArgs {
    /// Show all agents, including stopped ones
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

    println!("{}", table_header());
    for agent in agents {
        println!("{}", sanitize(&table_row(&agent)));
    }
    Ok(())
}

fn table_header() -> String {
    format!(
        "{:<12} {:<20} {:<10} {:<15} {:<20}",
        "ID", "NAME", "STATUS", "PORTS", "IMAGE"
    )
}

fn table_row(agent: &AgentInstance) -> String {
    format!(
        "{:<12} {:<20} {:<10} {:<15} {:<20}",
        short_id(&agent.id),
        agent.name,
        agent.status,
        ports_display(&agent.ports),
        agent.image,
    )
}

fn ports_display(ports: &[PortInfo]) -> String {
    ports
        .iter()
        .map(|p| format!("{}:{}", p.host_port, p.container_port))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests;
