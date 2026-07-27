//! Minimal, dependency-free Prometheus metrics for the egress broker.
//!
//! A full metrics crate (prometheus/opentelemetry) would pull a large
//! dependency tree; the broker's needs are a handful of monotonic counters
//! and gauges, so we implement the Prometheus text exposition format
//! directly. Everything is atomic so it can be updated from concurrent
//! request handlers without locking.

use std::sync::atomic::{AtomicU64, Ordering};

/// Cost is tracked in micro-dollars (u64) so it can live in an atomic;
/// rendered back to dollars in the exposition output.
const MICRO: f64 = 1_000_000.0;

#[derive(Default)]
pub struct BrokerMetrics {
    pub egress_total: AtomicU64,
    pub egress_denied_total: AtomicU64,
    pub egress_upstream_errors_total: AtomicU64,
    pub channel_messages_total: AtomicU64,
    pub channel_denied_total: AtomicU64,
    pub tool_calls_total: AtomicU64,
    pub tool_denied_total: AtomicU64,
    pub prompt_tokens_total: AtomicU64,
    pub completion_tokens_total: AtomicU64,
    pub cost_micros_total: AtomicU64,
}

impl BrokerMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inc_egress(&self) {
        self.egress_total.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_egress_denied(&self) {
        self.egress_denied_total.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_upstream_error(&self) {
        self.egress_upstream_errors_total
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_channel(&self) {
        self.channel_messages_total.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_channel_denied(&self) {
        self.channel_denied_total.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_tool_call(&self) {
        self.tool_calls_total.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_tool_denied(&self) {
        self.tool_denied_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Record token/cost usage observed on a completed egress response.
    pub fn add_usage(&self, prompt: u64, completion: u64, cost_usd: f64) {
        self.prompt_tokens_total
            .fetch_add(prompt, Ordering::Relaxed);
        self.completion_tokens_total
            .fetch_add(completion, Ordering::Relaxed);
        let micros = (cost_usd * MICRO).round() as u64;
        self.cost_micros_total.fetch_add(micros, Ordering::Relaxed);
    }

    /// Render all metrics in Prometheus text exposition format.
    pub fn render_prometheus(&self) -> String {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let mut out = String::new();

        let counter = |out: &mut String, name: &str, help: &str, val: u64| {
            out.push_str(&format!("# HELP {name} {help}\n"));
            out.push_str(&format!("# TYPE {name} counter\n"));
            out.push_str(&format!("{name} {val}\n"));
        };

        counter(
            &mut out,
            "qontain_egress_requests_total",
            "Egress requests that passed admission and were forwarded.",
            g(&self.egress_total),
        );
        counter(
            &mut out,
            "qontain_egress_denied_total",
            "Egress requests denied (unknown source, allowlist, or budget).",
            g(&self.egress_denied_total),
        );
        counter(
            &mut out,
            "qontain_egress_upstream_errors_total",
            "Egress requests that failed talking to the upstream.",
            g(&self.egress_upstream_errors_total),
        );
        counter(
            &mut out,
            "qontain_channel_messages_total",
            "Agent-to-agent channel messages delivered.",
            g(&self.channel_messages_total),
        );
        counter(
            &mut out,
            "qontain_channel_denied_total",
            "Channel messages denied (no wire or schema violation).",
            g(&self.channel_denied_total),
        );
        counter(
            &mut out,
            "qontain_tool_calls_total",
            "Tool calls admitted and dispatched.",
            g(&self.tool_calls_total),
        );
        counter(
            &mut out,
            "qontain_tool_denied_total",
            "Tool calls denied (not allowed or budget).",
            g(&self.tool_denied_total),
        );
        counter(
            &mut out,
            "qontain_prompt_tokens_total",
            "Prompt (input) tokens metered across all agents.",
            g(&self.prompt_tokens_total),
        );
        counter(
            &mut out,
            "qontain_completion_tokens_total",
            "Completion (output) tokens metered across all agents.",
            g(&self.completion_tokens_total),
        );

        // Cost is a counter but rendered as a float (dollars).
        let cost = g(&self.cost_micros_total) as f64 / MICRO;
        out.push_str(
            "# HELP qontain_cost_usd_total Estimated USD spend metered across all agents.\n",
        );
        out.push_str("# TYPE qontain_cost_usd_total counter\n");
        out.push_str(&format!("qontain_cost_usd_total {cost:.6}\n"));

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_is_valid_prometheus_text() {
        let m = BrokerMetrics::new();
        m.inc_egress();
        m.inc_egress();
        m.inc_egress_denied();
        m.inc_tool_call();
        m.add_usage(600, 400, 0.0105);

        let text = m.render_prometheus();
        // Every metric has HELP + TYPE + a sample line.
        assert!(text.contains("# TYPE qontain_egress_requests_total counter"));
        assert!(text.contains("qontain_egress_requests_total 2"));
        assert!(text.contains("qontain_egress_denied_total 1"));
        assert!(text.contains("qontain_tool_calls_total 1"));
        assert!(text.contains("qontain_prompt_tokens_total 600"));
        assert!(text.contains("qontain_completion_tokens_total 400"));
        // Cost rendered as dollars with fixed precision.
        assert!(
            text.contains("qontain_cost_usd_total 0.010500"),
            "text: {text}"
        );
    }

    #[test]
    fn counters_are_monotonic_under_repeated_increment() {
        let m = BrokerMetrics::new();
        for _ in 0..1000 {
            m.inc_egress();
        }
        assert!(
            m.render_prometheus()
                .contains("qontain_egress_requests_total 1000")
        );
    }
}
