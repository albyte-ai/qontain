use super::*;
use rstest::rstest;

const SURFACES: [(Surface, &str, &str); 5] = [
    (Surface::Egress, "qontain_egress_requests_total", "egress"),
    (
        Surface::Channel,
        "qontain_channel_messages_total",
        "channel",
    ),
    (Surface::Tool, "qontain_tool_calls_total", "tool"),
    (Surface::Tunnel, "qontain_tunnels_total", "tunnel"),
    (Surface::Mcp, "qontain_mcp_requests_total", "mcp"),
];

/// The value of the sample `name`, which must appear exactly once.
fn sample(text: &str, name: &str) -> String {
    let values: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .collect();
    assert_eq!(values.len(), 1, "{name} in {text}");
    values[0].to_string()
}

fn surface_samples(text: &str, admitted: &str, prefix: &str) -> [String; 3] {
    [
        sample(text, admitted),
        sample(text, &format!("qontain_{prefix}_denied_total")),
        sample(text, &format!("qontain_{prefix}_upstream_errors_total")),
    ]
}

#[test]
fn every_counter_is_a_documented_prometheus_counter_starting_at_zero() {
    let text = BrokerMetrics::new().render_prometheus();
    let mut names = Vec::new();
    let mut lines = text.lines();
    while let Some(help) = lines.next() {
        let name = help
            .strip_prefix("# HELP ")
            .and_then(|rest| rest.split_once(' '))
            .map(|(name, help)| {
                assert!(!help.is_empty(), "{name} has no help text");
                name
            })
            .unwrap_or_else(|| panic!("expected a HELP line, got {help:?}"));
        assert_eq!(
            lines.next(),
            Some(format!("# TYPE {name} counter").as_str())
        );
        let value = lines
            .next()
            .and_then(|l| l.strip_prefix(&format!("{name} ")));
        let expected = if name == "qontain_cost_usd_total" {
            "0.000000"
        } else {
            "0"
        };
        assert_eq!(value, Some(expected), "{name}");
        names.push(name);
    }
    let mut expected: Vec<String> = SURFACES
        .iter()
        .flat_map(|(_, admitted, prefix)| {
            [
                admitted.to_string(),
                format!("qontain_{prefix}_denied_total"),
                format!("qontain_{prefix}_upstream_errors_total"),
            ]
        })
        .collect();
    expected.extend(
        [
            "qontain_mcp_tools_filtered_total",
            "qontain_tunnel_bytes_total",
            "qontain_prompt_tokens_total",
            "qontain_completion_tokens_total",
            "qontain_metering_failures_total",
            "qontain_cost_usd_total",
        ]
        .map(String::from),
    );
    assert_eq!(names, expected);
}

#[rstest]
#[case::egress(0)]
#[case::channel(1)]
#[case::tool(2)]
#[case::tunnel(3)]
#[case::mcp(4)]
fn a_surface_counts_its_own_admissions_refusals_and_upstream_errors(#[case] index: usize) {
    let (surface, ..) = SURFACES[index];
    let m = BrokerMetrics::new();
    m.admitted(surface);
    m.denied(surface);
    m.denied(surface);
    (0..3).for_each(|_| m.upstream_error(surface));

    let text = m.render_prometheus();
    for (i, (_, admitted, prefix)) in SURFACES.iter().enumerate() {
        let expected = if i == index {
            ["1", "2", "3"]
        } else {
            ["0", "0", "0"]
        };
        assert_eq!(
            surface_samples(&text, admitted, prefix),
            expected,
            "{prefix}"
        );
    }
}

#[test]
fn tunnel_bytes_add_both_directions() {
    let m = BrokerMetrics::new();
    m.tunnel_bytes(10, 32);
    m.tunnel_bytes(0, 8);
    assert_eq!(
        sample(&m.render_prometheus(), "qontain_tunnel_bytes_total"),
        "50"
    );
}

#[test]
fn tools_filtered_from_mcp_lists_are_counted() {
    let m = BrokerMetrics::new();
    m.mcp_tools_filtered(3);
    m.mcp_tools_filtered(0);
    m.mcp_tools_filtered(2);
    assert_eq!(
        sample(&m.render_prometheus(), "qontain_mcp_tools_filtered_total"),
        "5"
    );
}

#[test]
fn metering_failures_are_counted() {
    let m = BrokerMetrics::new();
    m.metering_failed();
    m.metering_failed();
    let text = m.render_prometheus();
    assert_eq!(sample(&text, "qontain_metering_failures_total"), "2");
    assert_eq!(sample(&text, "qontain_prompt_tokens_total"), "0");
}

#[test]
fn usage_adds_tokens_and_cost() {
    let m = BrokerMetrics::new();
    m.add_usage(600, 400, 0.0105);
    m.add_usage(1, 2, 0.25);
    let text = m.render_prometheus();
    assert_eq!(sample(&text, "qontain_prompt_tokens_total"), "601");
    assert_eq!(sample(&text, "qontain_completion_tokens_total"), "402");
    assert_eq!(sample(&text, "qontain_cost_usd_total"), "0.260500");
    assert_eq!(sample(&text, "qontain_metering_failures_total"), "0");
}

#[rstest]
#[case::rounded_down(0.000_000_4, "0.000000")]
#[case::rounded_up(0.000_000_6, "0.000001")]
#[case::not_a_number(f64::NAN, "0.000000")]
#[case::negative(-1.0, "0.000000")]
fn a_cost_is_counted_to_the_nearest_micro_dollar_and_never_below_zero(
    #[case] cost_usd: f64,
    #[case] rendered: &str,
) {
    let m = BrokerMetrics::new();
    m.add_usage(0, 0, cost_usd);
    assert_eq!(
        sample(&m.render_prometheus(), "qontain_cost_usd_total"),
        rendered
    );
}

#[test]
fn counters_saturate_instead_of_wrapping() {
    let m = BrokerMetrics::new();
    m.add_usage(u64::MAX, u64::MAX, f64::INFINITY);
    m.add_usage(10, 10, 1.0);
    m.tunnel_bytes(u64::MAX, 1);
    m.tunnel_bytes(1, 0);
    let text = m.render_prometheus();
    let max = u64::MAX.to_string();
    assert_eq!(sample(&text, "qontain_prompt_tokens_total"), max);
    assert_eq!(sample(&text, "qontain_completion_tokens_total"), max);
    assert_eq!(sample(&text, "qontain_tunnel_bytes_total"), max);
    assert_eq!(
        sample(&text, "qontain_cost_usd_total"),
        format!("{:.6}", u64::MAX as f64 / MICRO)
    );
}

#[test]
fn concurrent_updates_are_never_lost() {
    const THREADS: u64 = 8;
    const UPDATES: u64 = 100_000;
    let m = BrokerMetrics::new();
    let start = std::sync::Barrier::new(THREADS as usize);
    std::thread::scope(|s| {
        for _ in 0..THREADS {
            s.spawn(|| {
                start.wait();
                (0..UPDATES).for_each(|_| m.admitted(Surface::Egress));
            });
        }
    });
    assert_eq!(
        sample(&m.render_prometheus(), "qontain_egress_requests_total"),
        (THREADS * UPDATES).to_string()
    );
}
