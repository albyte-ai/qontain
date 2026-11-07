use super::text::sanitize;
use clap::Args;
use qontain::runtime::{AgentInstance, PortInfo, Runtime};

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
        &agent.id[..agent.id.len().min(12)],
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
mod tests {
    use super::*;

    fn agent(id: &str, ports: &[(u16, u16)]) -> AgentInstance {
        AgentInstance {
            id: id.into(),
            name: "my-agent".into(),
            image: "agent:v1".into(),
            status: "running".into(),
            ports: ports.iter().copied().map(PortInfo::tcp).collect(),
            started_at: "2026-01-01".into(),
        }
    }

    #[test]
    fn ports_are_listed_host_to_container() {
        assert_eq!(ports_display(&[]), "");
        assert_eq!(
            ports_display(&agent("a", &[(8080, 80), (9090, 90)]).ports),
            "8080:80, 9090:90"
        );
    }

    #[test]
    fn rows_line_up_under_the_header_with_a_short_id() {
        let header = table_header();
        for column in ["ID", "NAME", "STATUS", "PORTS", "IMAGE"] {
            assert!(header.contains(column), "{column}");
        }
        let row = table_row(&agent("abcdef1234567890", &[(8080, 80)]));
        assert!(row.starts_with("abcdef123456 "), "{row}");
        assert!(!row.contains("7890"), "{row}");
        for field in ["my-agent", "running", "8080:80", "agent:v1"] {
            assert!(row.contains(field), "{field}: {row}");
        }
        assert_eq!(header.find("NAME"), row.find("my-agent"));
        assert!(table_row(&agent("short", &[])).starts_with("short "));
    }
}
