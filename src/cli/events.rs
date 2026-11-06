use clap::Args;
use qontain::state::events::EventLog;

#[derive(Args)]
pub struct EventsArgs {
    /// Run ID to show events for (defaults to the most recent run)
    pub run_id: Option<String>,

    /// List available runs instead of showing events
    #[arg(short, long, default_value_t = false)]
    pub list: bool,

    /// Filter by agent name
    #[arg(short, long)]
    pub agent: Option<String>,

    /// Filter by event kind (egress, egress_denied, tool_call, channel_message)
    #[arg(short, long)]
    pub kind: Option<String>,

    /// Output raw JSONL instead of the table
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

pub async fn execute(args: EventsArgs) -> anyhow::Result<()> {
    if args.list {
        let runs = EventLog::list_runs()?;
        if runs.is_empty() {
            println!("(no recorded runs)");
            return Ok(());
        }
        for run in runs {
            println!("{}", run);
        }
        return Ok(());
    }

    let run_id = match args.run_id {
        Some(id) => id,
        None => EventLog::list_runs()?
            .into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("No recorded runs found"))?,
    };

    let events = EventLog::read(&run_id)?;
    let filtered: Vec<_> = events
        .into_iter()
        .filter(|e| args.agent.as_ref().is_none_or(|a| &e.agent == a))
        .filter(|e| args.kind.as_ref().is_none_or(|k| &e.kind == k))
        .collect();

    if args.json {
        for event in &filtered {
            println!("{}", serde_json::to_string(event)?);
        }
        return Ok(());
    }

    println!("Run: {} ({} events)", run_id, filtered.len());
    println!(
        "{:<6} {:<10} {:<16} {:<18} DETAIL",
        "SEQ", "T+", "KIND", "AGENT"
    );
    let start = filtered.first().map(|e| e.ts_ms).unwrap_or_default();
    for event in &filtered {
        let offset = event.ts_ms.saturating_sub(start);
        println!(
            "{:<6} {:<10} {:<16} {:<18} {}",
            event.seq,
            format!("{}.{:03}s", offset / 1000, offset % 1000),
            event.kind,
            event.agent,
            summarize(&event.kind, &event.detail),
        );
    }

    Ok(())
}

fn summarize(kind: &str, detail: &serde_json::Value) -> String {
    let get = |key: &str| {
        detail
            .get(key)
            .map(|v| match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .unwrap_or_default()
    };

    match kind {
        "egress" => format!(
            "{} [{}] tokens={}+{} cost=${}",
            get("host"),
            get("status"),
            get("prompt_tokens"),
            get("completion_tokens"),
            get("cost_usd"),
        ),
        "egress_denied" => format!("{} ({})", get("host"), get("reason")),
        "tool_call" => format!("{} -> {}", get("tool"), get("outcome")),
        "channel_message" => match get("outcome").as_str() {
            "rejected_schema" => format!(
                "{} -> {} REJECTED by schema: {}",
                get("channel"),
                get("to_agent"),
                get("violations")
            ),
            "rejected_not_json" => format!(
                "{} -> {} REJECTED: not JSON",
                get("channel"),
                get("to_agent")
            ),
            _ => format!(
                "{} -> {} ({} bytes)",
                get("channel"),
                get("to_agent"),
                get("bytes")
            ),
        },
        _ => detail.to_string(),
    }
}
