//! Prometheus metrics for the egress broker, rendered in the text
//! exposition format. Every counter is an atomic so request handlers update
//! them without locking.

use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};

/// Cost is counted in micro-dollars so it fits an atomic integer.
const MICRO: f64 = 1_000_000.0;

/// Which broker surface a request arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Surface {
    Egress,
    Channel,
    Tool,
    Tunnel,
    Mcp,
}

#[derive(Default)]
struct SurfaceCounters {
    admitted: AtomicU64,
    denied: AtomicU64,
    upstream_errors: AtomicU64,
}

/// The broker's counters since it started.
#[derive(Default)]
pub struct BrokerMetrics {
    egress: SurfaceCounters,
    channel: SurfaceCounters,
    tool: SurfaceCounters,
    tunnel: SurfaceCounters,
    mcp: SurfaceCounters,
    mcp_tools_filtered: AtomicU64,
    tunnel_bytes: AtomicU64,
    prompt_tokens: AtomicU64,
    completion_tokens: AtomicU64,
    cost_micros: AtomicU64,
    metering_failures: AtomicU64,
}

fn saturating_add(counter: &AtomicU64, n: u64) {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let next = current.saturating_add(n);
        match counter.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(actual) => current = actual,
        }
    }
}

impl BrokerMetrics {
    /// Every counter at zero.
    pub fn new() -> Self {
        Self::default()
    }

    fn surface(&self, surface: Surface) -> &SurfaceCounters {
        match surface {
            Surface::Egress => &self.egress,
            Surface::Channel => &self.channel,
            Surface::Tool => &self.tool,
            Surface::Tunnel => &self.tunnel,
            Surface::Mcp => &self.mcp,
        }
    }

    /// A request that passed every check and was sent on.
    pub fn admitted(&self, surface: Surface) {
        saturating_add(&self.surface(surface).admitted, 1);
    }

    /// A request refused by the broker, for any reason.
    pub fn denied(&self, surface: Surface) {
        saturating_add(&self.surface(surface).denied, 1);
    }

    /// An admitted request whose upstream, tool backend or destination agent
    /// could not be reached or read.
    pub fn upstream_error(&self, surface: Surface) {
        saturating_add(&self.surface(surface).upstream_errors, 1);
    }

    /// Bytes a closed CONNECT tunnel carried, both ways.
    pub fn tunnel_bytes(&self, up: u64, down: u64) {
        saturating_add(&self.tunnel_bytes, up.saturating_add(down));
    }

    /// Tools an MCP server listed that the broker removed from a
    /// `tools/list` result.
    pub fn mcp_tools_filtered(&self, n: u64) {
        saturating_add(&self.mcp_tools_filtered, n);
    }

    /// A billable response whose usage could not be read.
    pub fn metering_failed(&self) {
        saturating_add(&self.metering_failures, 1);
    }

    /// Record token/cost usage observed on a completed egress response.
    pub fn add_usage(&self, prompt: u64, completion: u64, cost_usd: f64) {
        saturating_add(&self.prompt_tokens, prompt);
        saturating_add(&self.completion_tokens, completion);
        // `as` saturates, and maps NaN to 0.
        saturating_add(&self.cost_micros, (cost_usd * MICRO).round() as u64);
    }

    /// Render all metrics in Prometheus text exposition format.
    pub fn render_prometheus(&self) -> String {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let mut out = String::new();
        let mut counter = |name: &str, help: &str, val: String| {
            let _ = writeln!(out, "# HELP {name} {help}");
            let _ = writeln!(out, "# TYPE {name} counter");
            let _ = writeln!(out, "{name} {val}");
        };
        for (admitted, prefix, what, s) in [
            (
                "qontain_egress_requests_total",
                "egress",
                "Egress requests",
                &self.egress,
            ),
            (
                "qontain_channel_messages_total",
                "channel",
                "Channel messages",
                &self.channel,
            ),
            ("qontain_tool_calls_total", "tool", "Tool calls", &self.tool),
            (
                "qontain_tunnels_total",
                "tunnel",
                "CONNECT tunnels",
                &self.tunnel,
            ),
            (
                "qontain_mcp_requests_total",
                "mcp",
                "MCP requests",
                &self.mcp,
            ),
        ] {
            counter(
                admitted,
                &format!("{what} admitted and sent on."),
                g(&s.admitted).to_string(),
            );
            counter(
                &format!("qontain_{prefix}_denied_total"),
                &format!("{what} refused (breaker, auth, attribution, policy or budget)."),
                g(&s.denied).to_string(),
            );
            counter(
                &format!("qontain_{prefix}_upstream_errors_total"),
                &format!("{what} admitted but failed reaching their destination."),
                g(&s.upstream_errors).to_string(),
            );
        }
        counter(
            "qontain_mcp_tools_filtered_total",
            "Tools removed from MCP tools/list results: not in the agent's allowlist.",
            g(&self.mcp_tools_filtered).to_string(),
        );
        counter(
            "qontain_tunnel_bytes_total",
            "Bytes carried by closed CONNECT tunnels, both ways (not metered).",
            g(&self.tunnel_bytes).to_string(),
        );
        counter(
            "qontain_prompt_tokens_total",
            "Prompt (input) tokens metered across all agents.",
            g(&self.prompt_tokens).to_string(),
        );
        counter(
            "qontain_completion_tokens_total",
            "Completion (output) tokens metered across all agents.",
            g(&self.completion_tokens).to_string(),
        );
        counter(
            "qontain_metering_failures_total",
            "LLM responses whose usage could not be read; charged at their estimate.",
            g(&self.metering_failures).to_string(),
        );
        counter(
            "qontain_cost_usd_total",
            "Estimated USD spend metered across all agents.",
            format!("{:.6}", g(&self.cost_micros) as f64 / MICRO),
        );
        out
    }
}

#[cfg(test)]
mod tests;
