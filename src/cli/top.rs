use super::text::sanitize;
use clap::Args;
use qontain::spec::{Budget, BudgetRemaining, ComposeSpec};
use qontain::state::StateStore;
use qontain::state::usage::UsageStore;

const DEFAULT_COMPOSE_FILE: &str = "qontain-compose.yaml";

#[derive(Args)]
pub struct TopArgs {
    /// Compose file whose budgets are shown next to usage (default:
    /// ./qontain-compose.yaml when it exists, else every registered agent)
    #[arg(short, long)]
    pub file: Option<String>,

    /// Refresh continuously every N seconds (0 = print once and exit)
    #[arg(short, long, default_value_t = 0)]
    pub watch: u64,

    /// Output as JSON
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

pub async fn execute(args: TopArgs) -> anyhow::Result<()> {
    let compose = match &args.file {
        Some(file) => Some(ComposeSpec::from_file(file)?),
        None if std::path::Path::new(DEFAULT_COMPOSE_FILE).exists() => {
            Some(ComposeSpec::from_file(DEFAULT_COMPOSE_FILE)?)
        }
        None => None,
    };
    let usage_store = UsageStore::new()?;

    loop {
        let rows = rows(&usage_store, compose.as_ref())?;
        if args.json {
            println!("{}", serde_json::to_string(&rows)?);
        } else {
            render(&rows);
        }
        if args.watch == 0 {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_secs(args.watch)).await;
        if !args.json {
            print!("\x1B[2J\x1B[H");
        }
    }
}

#[derive(serde::Serialize)]
struct Row {
    agent: String,
    prompt_tokens: u64,
    completion_tokens: u64,
    total_tokens: u64,
    cost_usd: f64,
    requests: u64,
    tool_calls: u64,
    bytes_in: u64,
    bytes_out: u64,
    budget: Option<Budget>,
    remaining: Option<BudgetRemaining>,
}

fn rows(usage_store: &UsageStore, compose: Option<&ComposeSpec>) -> anyhow::Result<Vec<Row>> {
    let state = StateStore::new()?;
    let registered = state.list_agents()?;
    let names: Vec<String> = match compose {
        Some(c) => c.agents.keys().cloned().collect(),
        None => registered.iter().map(|a| a.name.clone()).collect(),
    };
    let now = now_secs();

    Ok(names
        .into_iter()
        .map(|name| {
            let usage = usage_store.get(&name).unwrap_or_default();
            let budget = compose
                .and_then(|c| c.agents.get(&name))
                .and_then(|s| s.budget.clone());
            let elapsed = registered
                .iter()
                .find(|a| a.name == name)
                .and_then(|a| a.started_at.parse::<u64>().ok())
                .map(|started| now.saturating_sub(started));
            let remaining = budget.as_ref().map(|b| {
                b.remaining(
                    usage.total_tokens(),
                    usage.cost_usd,
                    usage.tool_calls,
                    elapsed,
                )
            });
            Row {
                total_tokens: usage.total_tokens(),
                agent: name,
                prompt_tokens: usage.prompt_tokens,
                completion_tokens: usage.completion_tokens,
                cost_usd: usage.cost_usd,
                requests: usage.requests,
                tool_calls: usage.tool_calls,
                bytes_in: usage.bytes_in,
                bytes_out: usage.bytes_out,
                budget,
                remaining,
            }
        })
        .collect())
}

fn render(rows: &[Row]) {
    println!(
        "{:<18} {:>10} {:>10} {:>10} {:>8} {:>10} {:>16}",
        "AGENT", "TOKENS", "COST($)", "REQS", "TOOLS", "BYTES", "BUDGET LEFT"
    );
    if rows.is_empty() {
        println!("(no agents)");
        return;
    }
    for row in rows {
        let left = row
            .remaining
            .as_ref()
            .map_or_else(|| "unlimited".to_string(), ToString::to_string);
        println!(
            "{:<18} {:>10} {:>10.4} {:>10} {:>8} {:>10} {:>16}",
            sanitize(&row.agent),
            row.total_tokens,
            row.cost_usd,
            row.requests,
            row.tool_calls,
            row.bytes_in + row.bytes_out,
            left,
        );
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
