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
