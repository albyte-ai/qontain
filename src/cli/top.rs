use clap::Args;
use qontain::spec::ComposeSpec;
use qontain::state::usage::UsageStore;

#[derive(Args)]
pub struct TopArgs {
    /// Compose file — used to show budget limits next to usage
    #[arg(short, long, default_value = "qontain-compose.yaml")]
    pub file: String,

    /// Refresh continuously every N seconds (0 = print once and exit)
    #[arg(short, long, default_value_t = 0)]
    pub watch: u64,
}

pub async fn execute(args: TopArgs) -> anyhow::Result<()> {
    // Budgets are optional context: no compose file is fine.
    let compose = ComposeSpec::from_file(&args.file).ok();
    let usage_store = UsageStore::new()?;

    loop {
        render(&usage_store, compose.as_ref())?;
        if args.watch == 0 {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_secs(args.watch)).await;
        // Clear screen between refreshes
        print!("\x1B[2J\x1B[H");
    }
}

fn render(usage_store: &UsageStore, compose: Option<&ComposeSpec>) -> anyhow::Result<()> {
    println!(
        "{:<18} {:>10} {:>10} {:>10} {:>8} {:>10} {:>16}",
        "AGENT", "TOKENS", "COST($)", "REQS", "TOOLS", "BYTES", "BUDGET LEFT"
    );

    // Agents come from the compose file when available, else from the
    // runtime state store (whatever is currently registered).
    let names: Vec<String> = match compose {
        Some(c) => c.agents.keys().cloned().collect(),
        None => qontain::state::StateStore::new()?
            .list_agents()?
            .into_iter()
            .map(|a| a.name)
            .collect(),
    };

    if names.is_empty() {
        println!("(no agents)");
        return Ok(());
    }

    for name in names {
        let usage = usage_store.get(&name).unwrap_or_default();
        let budget_left = match compose
            .and_then(|c| c.agents.get(&name))
            .and_then(|s| s.budget.as_ref())
        {
            Some(budget) => {
                let mut parts = Vec::new();
                if let Some(max) = budget.max_tokens {
                    parts.push(format!("{}tok", max.saturating_sub(usage.total_tokens())));
                }
                if let Some(max) = budget.max_cost_usd {
                    parts.push(format!("${:.2}", (max - usage.cost_usd).max(0.0)));
                }
                if let Some(max) = budget.max_tool_calls {
                    parts.push(format!("{}tc", max.saturating_sub(usage.tool_calls)));
                }
                if parts.is_empty() {
                    "unlimited".to_string()
                } else {
                    parts.join(" ")
                }
            }
            None => "unlimited".to_string(),
        };

        println!(
            "{:<18} {:>10} {:>10.4} {:>10} {:>8} {:>10} {:>16}",
            name,
            usage.total_tokens(),
            usage.cost_usd,
            usage.requests,
            usage.tool_calls,
            usage.bytes_in + usage.bytes_out,
            budget_left,
        );
    }

    Ok(())
}
