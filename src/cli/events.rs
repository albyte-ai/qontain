use super::text::sanitize;
use clap::{Args, ValueEnum};
use qontain::state::events::{self, EventLog};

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

    /// Check the run's hash chain instead of showing its events; fails if
    /// a line was edited, removed or reordered
    #[arg(long, default_value_t = false, conflicts_with_all = ["list", "agent", "kind", "json"])]
    pub verify: bool,
}

/// `--kind` values: the flight recorder's event kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "snake_case")]
pub enum EventKind {
    Egress,
    EgressDenied,
    ToolCall,
    ChannelMessage,
    Tunnel,
    RecorderTruncated,
    ReplayDivergence,
}

impl From<EventKind> for events::EventKind {
    fn from(kind: EventKind) -> Self {
        match kind {
            EventKind::Egress => events::EventKind::Egress,
            EventKind::EgressDenied => events::EventKind::EgressDenied,
            EventKind::ToolCall => events::EventKind::ToolCall,
            EventKind::ChannelMessage => events::EventKind::ChannelMessage,
            EventKind::Tunnel => events::EventKind::Tunnel,
            EventKind::RecorderTruncated => events::EventKind::RecorderTruncated,
            EventKind::ReplayDivergence => events::EventKind::ReplayDivergence,
        }
    }
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        events::EventKind::from(self).as_str()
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

    if args.verify {
        let verification = EventLog::verify(&run_id)?;
        for problem in &verification.problems {
            println!("{}", sanitize(problem));
        }
        if !verification.intact() {
            anyhow::bail!(
                "run {}: hash chain broken ({} problems in {} events)",
                sanitize(&run_id),
                verification.problems.len(),
                verification.events
            );
        }
        println!(
            "run {}: {} events, hash chain intact",
            sanitize(&run_id),
            verification.events
        );
        return Ok(());
    }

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
            sanitize(&summarize(event.kind, &event.detail)),
        );
    }

    Ok(())
}

fn summarize(kind: events::EventKind, detail: &serde_json::Value) -> String {
    let summary = summarize_kind(kind, detail);
    if detail.get("bodies_dropped").is_some_and(|v| v == true) {
        format!("{summary} (bodies not recorded: byte cap)")
    } else {
        summary
    }
}

fn summarize_kind(kind: events::EventKind, detail: &serde_json::Value) -> String {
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
        events::EventKind::Egress => format!(
            "{} [{}] tokens={}+{} cost=${}",
            get("host"),
            get("status"),
            get("prompt_tokens"),
            get("completion_tokens"),
            get("cost_usd"),
        ),
        events::EventKind::EgressDenied => format!("{} ({})", get("host"), get("reason")),
        events::EventKind::ToolCall => format!("{} -> {}", get("tool"), get("outcome")),
        events::EventKind::Tunnel => format!(
            "{}:{} ({}) up={} down={} {}",
            get("host"),
            get("port"),
            get("resolved_ip"),
            get("bytes_up"),
            get("bytes_down"),
            get("end"),
        ),
        events::EventKind::RecorderTruncated => format!(
            "byte cap {} reached: bodies are no longer recorded",
            get("max_bytes")
        ),
        events::EventKind::ReplayDivergence => format!(
            "{} {} differs from the recording ({})",
            get("surface"),
            match get("tool").as_str() {
                "" => format!("{} {}/{}", get("method"), get("host"), get("path")),
                tool => tool.to_string(),
            },
            get("differed"),
        ),
        events::EventKind::ChannelMessage => match get("outcome").as_str() {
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

    #[test]
    fn every_recorded_kind_can_be_filtered() {
        for recorded in qontain::state::events::EventKind::ALL {
            assert!(
                EventKind::value_variants()
                    .iter()
                    .any(|k| k.as_str() == recorded.as_str()),
                "--kind cannot select {recorded}"
            );
        }
    }
}
