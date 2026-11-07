use super::text::sanitize;
use clap::{Args, ValueEnum};
use qontain::state::events::{EventLog, kind};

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

    /// Filter by event kind
    #[arg(short, long, value_enum)]
    pub kind: Option<EventKind>,

    /// Output JSON: one event per line, or an array of runs with --list
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// The kinds of event the flight recorder writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "snake_case")]
pub enum EventKind {
    Egress,
    EgressDenied,
    ToolCall,
    ChannelMessage,
    AgentStarted,
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::Egress => kind::EGRESS,
            EventKind::EgressDenied => kind::EGRESS_DENIED,
            EventKind::ToolCall => kind::TOOL_CALL,
            EventKind::ChannelMessage => kind::CHANNEL_MESSAGE,
            EventKind::AgentStarted => kind::AGENT_STARTED,
        }
    }
}

pub async fn execute(args: EventsArgs) -> anyhow::Result<()> {
    if args.list {
        let runs = EventLog::list_runs()?;
        if args.json {
            let runs: Vec<_> = runs
                .iter()
                .map(|r| serde_json::json!({ "run_id": r }))
                .collect();
            println!("{}", serde_json::to_string_pretty(&runs)?);
            return Ok(());
        }
        if runs.is_empty() {
            println!("(no recorded runs)");
            return Ok(());
        }
        for run in runs {
            println!("{}", sanitize(&run));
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
        .filter(|e| args.kind.is_none_or(|k| e.kind == k.as_str()))
        .collect();

    if args.json {
        for event in &filtered {
            println!("{}", serde_json::to_string(event)?);
        }
        return Ok(());
    }

    println!("Run: {} ({} events)", sanitize(&run_id), filtered.len());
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
            sanitize(&event.kind),
            sanitize(&event.agent),
            sanitize(&summarize(&event.kind, &event.detail)),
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
        kind::EGRESS => format!(
            "{} [{}] tokens={}+{} cost=${}",
            get("host"),
            get("status"),
            get("prompt_tokens"),
            get("completion_tokens"),
            get("cost_usd"),
        ),
        kind::EGRESS_DENIED => format!("{} ({})", get("host"), get("reason")),
        kind::TOOL_CALL => format!("{} -> {}", get("tool"), get("outcome")),
        kind::CHANNEL_MESSAGE => match get("outcome").as_str() {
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

#[cfg(test)]
mod tests {
    use super::EventKind;
    use clap::ValueEnum;

    #[test]
    fn kind_names_match_the_recorder() {
        for kind in EventKind::value_variants() {
            let name = kind.to_possible_value().unwrap();
            assert_eq!(name.get_name(), kind.as_str());
        }
    }
}
