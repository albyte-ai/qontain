//! Snapshots of what users read: CLI help, `qontain events` rendering of a
//! fixed flight recorder log, and spec parse errors. A change shows up as a
//! diff in tests/snapshots; review it with `cargo insta review` (or rerun
//! with INSTA_UPDATE=always and read the diff) and commit the new snapshot.

use qontain::spec::broker::BrokerConfig;
use qontain::spec::{AgentSpec, ComposeSpec};
use std::path::Path;
use std::process::Command;

fn qontain(home: &Path, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_qontain"))
        .env("QONTAIN_HOME", home)
        .env_remove("RUST_LOG")
        .env("NO_COLOR", "1")
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "qontain {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

const SUBCOMMANDS: &[&[&str]] = &[
    &[],
    &["build"],
    &["push"],
    &["pull"],
    &["images"],
    &["run"],
    &["compose"],
    &["compose", "up"],
    &["compose", "down"],
    &["compose", "status"],
    &["compose", "replay"],
    &["ps"],
    &["logs"],
    &["inspect"],
    &["stop"],
    &["events"],
    &["top"],
    &["broker"],
    &["kill-all"],
    &["dashboard"],
    &["doctor"],
    &["init"],
];

#[test]
fn help_output() {
    let home = tempfile::tempdir().unwrap();
    for sub in SUBCOMMANDS {
        let mut args = sub.to_vec();
        args.push("--help");
        let name = if sub.is_empty() {
            "help".to_string()
        } else {
            format!("help_{}", sub.join("_").replace('-', "_"))
        };
        insta::assert_snapshot!(name, qontain(home.path(), &args));
    }
}

#[test]
fn events_rendering() {
    let home = tempfile::tempdir().unwrap();
    let events = home.path().join("events");
    std::fs::create_dir_all(&events).unwrap();
    std::fs::copy(
        "tests/fixtures/events/run-fixture.jsonl",
        events.join("run-fixture.jsonl"),
    )
    .unwrap();
    insta::assert_snapshot!(
        "events_text",
        qontain(home.path(), &["events", "run-fixture"])
    );
    insta::assert_snapshot!(
        "events_text_filtered",
        qontain(
            home.path(),
            &[
                "events",
                "run-fixture",
                "--agent",
                "writer",
                "--kind",
                "egress_denied"
            ]
        )
    );
}

const QONTAINFILE: &str = r#"name: agent
version: "0.1"
runtime:
  base: alpine:3.22
  isolation: container
model: claude-sonnet-4-5
entrypoint: /bin/true
"#;

fn qontainfile_with(extra: &str) -> String {
    format!("{QONTAINFILE}{extra}")
}

fn error_of<T>(result: anyhow::Result<T>) -> String {
    match result {
        Ok(_) => "(accepted)".to_string(),
        Err(e) => format!("{e:#}"),
    }
}

#[test]
fn spec_parse_errors() {
    AgentSpec::parse(QONTAINFILE).expect("the base Qontainfile is valid");
    let agent_cases: Vec<(&str, String)> = vec![
        ("empty", String::new()),
        ("not yaml", "name: [unclosed".into()),
        (
            "missing entrypoint",
            QONTAINFILE.replace("entrypoint: /bin/true\n", ""),
        ),
        (
            "unknown field",
            qontainfile_with("budjet:\n  max_tokens: 1\n"),
        ),
        (
            "bad name",
            QONTAINFILE.replace("name: agent", "name: Bad_Name!"),
        ),
        (
            "bad version",
            QONTAINFILE.replace("version: \"0.1\"", "version: \"\""),
        ),
        (
            "wasm isolation",
            QONTAINFILE.replace("isolation: container", "isolation: wasm"),
        ),
        (
            "unknown isolation",
            QONTAINFILE.replace("isolation: container", "isolation: vm"),
        ),
        (
            "zero budget",
            qontainfile_with("budget:\n  max_tokens: 0\n"),
        ),
        (
            "negative cost",
            qontainfile_with("budget:\n  max_cost_usd: -1\n"),
        ),
        (
            "bad on_exceed",
            qontainfile_with("budget:\n  max_tokens: 5\n  on_exceed: explode\n"),
        ),
        (
            "bad port",
            qontainfile_with("ports:\n  - host: 0\n    container: 80\n"),
        ),
        (
            "bad memory",
            qontainfile_with("").replace(
                "  isolation: container\n",
                "  isolation: container\n  resources:\n    memory: lots\n",
            ),
        ),
        (
            "unmetered not allowlisted",
            qontainfile_with(
                "permissions:\n  network:\n    outbound: [api.openai.com]\n    unmetered: [api.anthropic.com/v1/messages/batches]\n",
            ),
        ),
        (
            "credential not allowlisted",
            qontainfile_with(
                "permissions:\n  network:\n    outbound: [api.openai.com]\n    credentials:\n      api.anthropic.com:\n        header: x-api-key\n        from_env: KEY\n",
            ),
        ),
        (
            "credential without source",
            qontainfile_with(
                "permissions:\n  network:\n    outbound: [api.anthropic.com]\n    credentials:\n      api.anthropic.com:\n        header: x-api-key\n",
            ),
        ),
    ];
    let compose_cases: Vec<(&str, &str)> = vec![
        ("compose empty", ""),
        (
            "compose bad version",
            "version: \"2\"\nagents:\n  a:\n    image: a:1\n",
        ),
        (
            "compose unknown field",
            "version: \"1\"\nagents:\n  a:\n    image: a:1\n    budjet: {}\n",
        ),
        (
            "compose dependency cycle",
            "version: \"1\"\nagents:\n  a:\n    image: a:1\n    depends_on: [b]\n  b:\n    image: b:1\n    depends_on: [a]\n",
        ),
        (
            "compose unknown dependency",
            "version: \"1\"\nagents:\n  a:\n    image: a:1\n    depends_on: [ghost]\n",
        ),
        (
            "compose wire to nobody",
            "version: \"1\"\nagents:\n  a:\n    image: a:1\nwires:\n  - from: a.out\n    to: ghost\n",
        ),
        (
            "compose bad wire source",
            "version: \"1\"\nagents:\n  a:\n    image: a:1\nwires:\n  - from: a\n    to: a\n",
        ),
        (
            "compose unsupported schema keyword",
            "version: \"1\"\nagents:\n  a:\n    image: a:1\n  b:\n    image: b:1\nwires:\n  - from: a.out\n    to: b\n    schema: {oneOf: []}\n",
        ),
    ];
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
    for (name, yaml) in &agent_cases {
        report.push_str(&format!(
            "## {name}\n{}\n\n",
            error_of(AgentSpec::parse(yaml))
        ));
    }
    for (name, yaml) in &compose_cases {
        report.push_str(&format!(
            "## {name}\n{}\n\n",
            error_of(ComposeSpec::parse(yaml).and_then(|spec| spec.startup_order()))
        ));
    }
    for (name, yaml) in &broker_cases {
        report.push_str(&format!(
            "## {name}\n{}\n\n",
            error_of(BrokerConfig::parse(yaml))
        ));
    }
    insta::assert_snapshot!("spec_parse_errors", report);
}
