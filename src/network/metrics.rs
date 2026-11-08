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
}

#[derive(Default)]
struct SurfaceCounters {
    admitted: AtomicU64,
    denied: AtomicU64,
    upstream_errors: AtomicU64,
}

#[derive(Default)]
pub struct BrokerMetrics {
    egress: SurfaceCounters,
    channel: SurfaceCounters,
    tool: SurfaceCounters,
    tunnel: SurfaceCounters,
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
    pub fn new() -> Self {
        Self::default()
    }

    fn surface(&self, surface: Surface) -> &SurfaceCounters {
        match surface {
            Surface::Egress => &self.egress,
            Surface::Channel => &self.channel,
            Surface::Tool => &self.tool,
            Surface::Tunnel => &self.tunnel,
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
        for (prefix, what, s) in [
            ("egress", "Egress requests", &self.egress),
            ("channel", "Channel messages", &self.channel),
            ("tool", "Tool calls", &self.tool),
            ("tunnel", "CONNECT tunnels", &self.tunnel),
        ] {
            let admitted = match prefix {
                "egress" => "qontain_egress_requests_total",
                "channel" => "qontain_channel_messages_total",
                "tunnel" => "qontain_tunnels_total",
                _ => "qontain_tool_calls_total",
            };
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
mod tests {
    use super::*;

    #[test]
    fn render_is_valid_prometheus_text() {
        let m = BrokerMetrics::new();
        m.admitted(Surface::Egress);
        m.admitted(Surface::Egress);
        m.denied(Surface::Egress);
        m.admitted(Surface::Tool);
        m.denied(Surface::Channel);
        m.upstream_error(Surface::Tool);
        m.metering_failed();
        m.add_usage(600, 400, 0.0105);
        m.admitted(Surface::Tunnel);
        m.tunnel_bytes(10, 32);

        let text = m.render_prometheus();
        for line in [
            "# TYPE qontain_egress_requests_total counter",
            "qontain_egress_requests_total 2",
            "qontain_egress_denied_total 1",
            "qontain_tool_calls_total 1",
            "qontain_channel_denied_total 1",
            "qontain_tool_upstream_errors_total 1",
            "qontain_metering_failures_total 1",
            "qontain_prompt_tokens_total 600",
            "qontain_completion_tokens_total 400",
            "qontain_cost_usd_total 0.010500",
            "qontain_tunnels_total 1",
            "qontain_tunnel_bytes_total 42",
        ] {
            assert!(
                text.lines().any(|l| l == line),
                "missing {line:?} in {text}"
            );
        }
    }

    #[test]
    fn counters_saturate_instead_of_wrapping() {
        let m = BrokerMetrics::new();
        m.add_usage(u64::MAX, u64::MAX, f64::INFINITY);
        m.add_usage(10, 10, 1.0);
        let text = m.render_prometheus();
        assert!(text.contains(&format!("qontain_prompt_tokens_total {}", u64::MAX)));
        assert!(text.contains(&format!("qontain_completion_tokens_total {}", u64::MAX)));
    }
}
