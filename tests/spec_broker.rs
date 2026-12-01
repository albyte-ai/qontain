//! The standalone broker's config file (`qontain broker --config`).

use qontain::spec::broker::BrokerConfig;

fn error_of<T>(result: anyhow::Result<T>) -> String {
    match result {
        Ok(_) => "(accepted)".to_string(),
        Err(e) => format!("{e:#}"),
    }
}

/// The message of every kind of broker config mistake, reviewed in
/// tests/snapshots/spec_broker__parse_errors.snap.
#[test]
fn every_broker_config_mistake_has_the_reviewed_message() {
    let broker_cases: Vec<(&str, &str)> = vec![
        ("broker unknown field", "agentz: []\n"),
        (
            "broker agent without source ips",
            "agents:\n  - name: a\n    source_ips: []\n",
        ),
        (
            "broker duplicate agent",
            "agents:\n  - name: a\n    source_ips: [10.0.0.1]\n  - name: a\n    source_ips: [10.0.0.2]\n",
        ),
        (
            "broker shared source ip",
            "agents:\n  - name: a\n    source_ips: [10.0.0.1]\n  - name: b\n    source_ips: [10.0.0.1]\n",
        ),
        ("broker bad ceiling", "max_total_cost_usd: 0\n"),
        (
            "broker bad wire address",
            "agents:\n  - name: a\n    source_ips: [10.0.0.1]\n  - name: b\n    source_ips: [10.0.0.2]\nwires:\n  - from: a.out\n    to: b\n    to_addr: nowhere\n    key: {from_env: WIRE_KEY_B}\n",
        ),
    ];

    let mut report = String::new();
    for (name, yaml) in &broker_cases {
        report.push_str(&format!(
            "## {name}\n{}\n\n",
            error_of(BrokerConfig::parse(yaml))
        ));
    }
    insta::assert_snapshot!("parse_errors", report);
}

#[test]
fn a_broker_agents_mcp_servers_are_read_and_validated() {
    let agent = "agents:\n  - name: a\n    source_ips: [10.0.0.5]\n";
    let config = BrokerConfig::parse(&format!(
        "{agent}    mcp:\n      issues:\n        url: https://mcp.example.com/mcp\n        tools: [search]\n"
    ))
    .unwrap();
    assert_eq!(config.agents[0].mcp["issues"].tool_names(), ["search"]);

    let overlapping = error_of(BrokerConfig::parse(&format!(
        "{agent}    outbound: [example.com]\n    mcp:\n      issues: {{url: \"https://mcp.example.com/mcp\"}}\n"
    )));
    assert!(
        overlapping.starts_with("agent 'a': mcp: server issues: "),
        "{overlapping}"
    );
    assert!(
        overlapping.contains("outbound entry example.com"),
        "{overlapping}"
    );
    let insecure = error_of(BrokerConfig::parse(&format!(
        "{agent}    mcp:\n      issues: {{url: \"http://mcp.example.com/mcp\"}}\n"
    )));
    assert!(insecure.contains("http needs private: true"), "{insecure}");
}

#[test]
fn the_standalone_broker_refuses_a_stdio_server_it_cannot_launch() {
    let err = error_of(BrokerConfig::parse(
        "agents:\n  - name: a\n    source_ips: [10.0.0.5]\n    mcp:\n      files: {command: /usr/bin/files-mcp}\n",
    ));
    assert!(err.starts_with("agent 'a': mcp: server files: "), "{err}");
    assert!(err.contains("does not launch stdio servers"), "{err}");
}
