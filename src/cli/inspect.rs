use super::text::sanitize;
use clap::Args;
use qontain::runtime::{PortInfo, Runtime};
use qontain::spec::{Budget, BudgetRemaining, ComposeSpec};
use qontain::state::AgentGrants;
use qontain::state::events::{Event, EventKind, EventLog};
use qontain::state::usage::UsageStore;

/// Events read from the end of each run's log when looking for an agent.
const EVENT_SCAN_LINES: usize = 5000;
/// How far back from the end of each run's log events are read.
const EVENT_SCAN_BYTES: u64 = 64 << 20;
/// Tool calls shown.
const TOOL_CALLS_SHOWN: usize = 20;

#[derive(Args)]
pub struct InspectArgs {
    /// Agent name or ID
    pub agent: String,

    /// Show ports, broker traffic, outbound hosts and MCP servers
    #[arg(long, default_value_t = false)]
    pub network: bool,

    /// Show token and cost usage and the budget
    #[arg(long, default_value_t = false)]
    pub usage: bool,

    /// Show allowed tools and recorded tool calls
    #[arg(long, default_value_t = false)]
    pub tools: bool,

    /// Output as JSON
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(serde::Serialize)]
struct Inspection {
    id: String,
    name: String,
    image: String,
    status: String,
    started_at: String,
    ports: Vec<PortInfo>,
    usage: Usage,
    /// The budget the agent was started with, or else the one a running
    /// supervisor's compose file gives it; `None` when neither is known.
    budget: Option<Budget>,
    budget_remaining: Option<BudgetRemaining>,
    /// The outbound hosts, tools and MCP servers the agent was started
    /// with; `None` when they are not on record.
    grants: Option<AgentGrants>,
    /// The newest recorded run with events from this agent.
    run_id: Option<String>,
    tool_calls: Vec<ToolCall>,
}

#[derive(serde::Serialize)]
struct Usage {
    prompt_tokens: u64,
    completion_tokens: u64,
    total_tokens: u64,
    cost_usd: f64,
    requests: u64,
    tool_calls: u64,
    bytes_in: u64,
    bytes_out: u64,
}

#[derive(serde::Serialize)]
struct ToolCall {
    seq: u64,
    ts_ms: u64,
    tool: String,
    outcome: String,
}

pub async fn execute(args: InspectArgs, runtime: &dyn Runtime) -> anyhow::Result<()> {
    let info = runtime.inspect(&args.agent).await?;
    let usage = UsageStore::new()?.get(&info.name).unwrap_or_default();
    // The budget the agent was started with, as recorded; a running
    // supervisor's compose file for agents recorded without one.
    let budget = info.budget.clone().or_else(|| compose_budget(&info.name));
    let elapsed = info
        .started_at
        .parse::<u64>()
        .ok()
        .map(|started| qontain::state::clock::now_secs().saturating_sub(started));
    let budget_remaining = budget.as_ref().map(|b| {
        b.remaining(
            usage.total_tokens(),
            usage.cost_usd,
            usage.tool_calls,
            elapsed,
        )
    });
    let (run_id, events) = newest_run_with(&info.name);
    let mut tool_calls: Vec<ToolCall> = events
        .iter()
        .filter(|e| e.kind == EventKind::ToolCall)
        .map(|e| ToolCall {
            seq: e.seq,
            ts_ms: e.ts_ms,
            tool: detail_str(e, "tool"),
            outcome: detail_str(e, "outcome"),
        })
        .collect();
    let skip = tool_calls.len().saturating_sub(TOOL_CALLS_SHOWN);
    tool_calls.drain(..skip);

    let inspection = Inspection {
        id: info.id,
        name: info.name,
        image: info.image,
        status: info.status,
        started_at: info.started_at,
        ports: info.ports,
        usage: Usage {
            prompt_tokens: usage.prompt_tokens,
            completion_tokens: usage.completion_tokens,
            total_tokens: usage.total_tokens(),
            cost_usd: usage.cost_usd,
            requests: usage.requests,
            tool_calls: usage.tool_calls,
            bytes_in: usage.bytes_in,
            bytes_out: usage.bytes_out,
        },
        budget,
        budget_remaining,
        grants: info.grants,
        run_id,
        tool_calls,
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&inspection)?);
        return Ok(());
    }

    let all = !args.network && !args.usage && !args.tools;
    println!("Agent: {}", sanitize(&inspection.name));
    println!("ID: {}", sanitize(&inspection.id));
    println!("Image: {}", sanitize(&inspection.image));
    println!("Status: {}", sanitize(&inspection.status));
    println!("Started: {}", sanitize(&inspection.started_at));

    if all || args.network {
        let ports: Vec<String> = inspection
            .ports
            .iter()
            .map(|p| format!("{}:{}", p.host_port, p.container_port))
            .collect();
        println!("\n=== Network ===");
        println!("  Ports: {}", ports.join(", "));
        println!("  Bytes in (via broker): {}", inspection.usage.bytes_in);
        println!("  Bytes out (via broker): {}", inspection.usage.bytes_out);
        if let Some(grants) = &inspection.grants {
            for line in network_grant_lines(grants) {
                println!("  {line}");
            }
        }
    }

    if all || args.usage {
        let u = &inspection.usage;
        println!("\n=== Usage ===");
        println!(
            "  Tokens used: {} ({} prompt, {} completion)",
            u.total_tokens, u.prompt_tokens, u.completion_tokens
        );
        println!("  Cost: ${:.4}", u.cost_usd);
        println!("  Requests: {}", u.requests);
        println!("  Tool calls: {}", u.tool_calls);
        if let Some(remaining) = &inspection.budget_remaining {
            println!("  Budget remaining: {remaining}");
        }
    }

    if all || args.tools {
        match &inspection.run_id {
            Some(run) => println!("\n=== Tool calls (run {}) ===", sanitize(run)),
            None => println!("\n=== Tool calls ==="),
        }
        if let Some(grants) = &inspection.grants {
            println!("  Allowed tools: {}", listed(&grants.tools));
        }
        if inspection.tool_calls.is_empty() {
            println!("  (none recorded)");
        }
        for call in &inspection.tool_calls {
            println!(
                "  #{} {} -> {}",
                call.seq,
                sanitize(&call.tool),
                sanitize(&call.outcome)
            );
        }
    }

    Ok(())
}

/// The `Outbound` and MCP server lines of the network section.
fn network_grant_lines(grants: &AgentGrants) -> Vec<String> {
    let mut lines = vec![format!("Outbound: {}", listed(&grants.outbound))];
    if grants.mcp.is_empty() {
        lines.push("MCP servers: (none)".to_string());
    }
    lines.extend(grants.mcp.iter().map(|server| {
        format!(
            "MCP server {} ({}): {}",
            sanitize(&server.name),
            sanitize(&server.host),
            listed(&server.tools)
        )
    }));
    lines
}

/// `items` joined for display, or `(none)`.
fn listed(items: &[String]) -> String {
    if items.is_empty() {
        return "(none)".to_string();
    }
    items
        .iter()
        .map(|item| sanitize(item))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The budget a running supervisor's compose file gives `agent`.
fn compose_budget(agent: &str) -> Option<Budget> {
    let supervisors = qontain::state::supervisor::list_all().ok()?;
    supervisors
        .iter()
        .filter(|s| super::supervisors::is_alive(s.pid))
        .filter_map(|s| ComposeSpec::from_file(&s.compose_file).ok())
        .find_map(|c| c.agents.get(agent).and_then(|a| a.budget.clone()))
}

/// The newest recorded run with events from `agent`, and those events.
fn newest_run_with(agent: &str) -> (Option<String>, Vec<Event>) {
    let (Ok(runs), Ok(dir)) = (EventLog::list_runs(), EventLog::events_dir()) else {
        return (None, Vec::new());
    };
    for run in runs {
        if EventLog::validate_run_id(&run).is_err() {
            continue;
        }
        let path = dir.join(format!("{run}.jsonl"));
        let Ok(lines) = qontain::tail::last_lines(&path, EVENT_SCAN_LINES, EVENT_SCAN_BYTES) else {
            continue;
        };
        let events: Vec<Event> = lines
            .iter()
            .filter_map(|l| serde_json::from_str::<Event>(l).ok())
            .filter(|e| e.agent == agent)
            .collect();
        if !events.is_empty() {
            return (Some(run), events);
        }
    }
    (None, Vec::new())
}

fn detail_str(event: &Event, key: &str) -> String {
    match event.detail.get(key) {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests;
