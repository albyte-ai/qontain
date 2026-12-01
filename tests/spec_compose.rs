#[path = "common/runtime.rs"]
mod runtime_fixtures;

use qontain::spec::ComposeSpec;
use qontain::spec::agent::IsolationType;
use rstest::rstest;
use runtime_fixtures::isolated_home;

fn rejected(yaml: &str) -> String {
    match ComposeSpec::parse(yaml) {
        Ok(_) => panic!("accepted:\n{yaml}"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn parse_valid_compose_spec() {
    let yaml = r#"
version: "1"
agents:
  researcher:
    image: researcher:latest
    ports: ["8080:8080"]
    tools: [web-search]
  coder:
    image: coder:latest
    ports: ["8081:8080"]
    depends_on: [researcher]
"#;
    let spec = ComposeSpec::parse(yaml).unwrap();
    assert_eq!(spec.agents.len(), 2);
    assert!(spec.agents.contains_key("researcher"));
    assert!(spec.agents.contains_key("coder"));
    assert!(spec.networks.is_empty());
}

#[test]
fn example_compose_files_parse() {
    let spec = ComposeSpec::from_file("examples/governance-demo/qontain-compose.yaml")
        .unwrap_or_else(|e| panic!("{e:#}"));
    assert_eq!(spec.wires.len(), 1);
}

#[test]
fn unknown_fields_are_rejected_by_name() {
    for (yaml, key) in [
        (
            "agents:\n  a:\n    image: a:1\n    budjet:\n      max_tokens: 1\n",
            "budjet",
        ),
        (
            "agents:\n  a:\n    image: a:1\nwire:\n  - from: a.x\n    to: a\n",
            "wire",
        ),
        (
            "agents:\n  a:\n    image: a:1\n    budget:\n      max_cost: 1\n",
            "max_cost",
        ),
        (
            "agents:\n  a:\n    image: a:1\nwires:\n  - from: a.x\n    to: a\n    shema: {}\n",
            "shema",
        ),
        (
            "agents:\n  a:\n    image: a:1\n    healthcheck:\n      endpoint: /h\n      timeout: 1\n",
            "timeout",
        ),
    ] {
        let err = rejected(yaml);
        assert!(err.contains(key), "{key}: {err}");
    }
}

#[test]
fn agent_names_are_validated() {
    for name in ["Researcher", "-rm", "\"../up\"", "a.b", "\"has space\""] {
        let err = rejected(&format!("agents:\n  {name}:\n    image: a:1\n"));
        assert!(err.contains("invalid agent name"), "{name}: {err}");
    }
}

#[test]
fn unsupported_fields_are_rejected_not_ignored() {
    let err = rejected("agents:\n  a:\n    build: ./a\n");
    assert!(err.contains("qontain build"), "{err}");
    let err = rejected("agents:\n  a:\n    image: a:1\n    build: ./a\n");
    assert!(err.contains("build"), "{err}");
    let err = rejected("agents:\n  a:\n    image: a:1\n    isolation: wasm\n");
    assert!(err.contains("wasm is not supported"), "{err}");
    let err = rejected("agents:\n  a:\n    image: a:1\n    replicas: 0\n");
    assert!(err.contains("replicas=0"), "{err}");
    let err = rejected("agents:\n  a:\n    image: a:1\n    entrypoint: \"\"\n");
    assert!(err.contains("entrypoint"), "{err}");
    let err = rejected("version: \"3\"\nagents:\n  a:\n    image: a:1\n");
    assert!(err.contains("version"), "{err}");
}

#[test]
fn ports_are_compared_numerically() {
    let err = rejected(
        "agents:\n  a:\n    image: a:1\n    ports: [\"080:80\"]\n  b:\n    image: b:1\n    ports: [\"80:81\"]\n",
    );
    assert!(err.contains("duplicate host port '80'"), "{err}");
    let err = rejected("agents:\n  a:\n    image: a:1\n    ports: [\"8080:80\", \"8081:080\"]\n");
    assert!(err.contains("duplicate container port"), "{err}");
    for bad in ["0:80", "80:0", "65536:80"] {
        let err = rejected(&format!(
            "agents:\n  a:\n    image: a:1\n    ports: [\"{bad}\"]\n"
        ));
        assert!(err.contains("1-65535"), "{bad}: {err}");
    }
}

#[test]
fn service_budgets_healthchecks_and_volumes_are_validated() {
    for (yaml, needle) in [
        ("    budget:\n      max_cost_usd: .nan\n", "max_cost_usd"),
        ("    budget:\n      max_tokens: 0\n", "max_tokens"),
        (
            "    healthcheck:\n      endpoint: /h\n      interval_secs: 0\n",
            "interval_secs",
        ),
        ("    volumes: [\"./a:/a:RO\"]\n", "mode must be ro or rw"),
        ("    volumes: [\"./a:a\"]\n", "must be absolute"),
    ] {
        let err = rejected(&format!("agents:\n  a:\n    image: a:1\n{yaml}"));
        assert!(err.contains(needle), "{needle}: {err}");
    }
}

#[test]
fn a_wire_source_is_declared_once() {
    let err = rejected(
        "agents:\n  a:\n    image: a:1\n  b:\n    image: b:1\n  c:\n    image: c:1\nwires:\n  - from: a.out\n    to: b\n  - from: a.out\n    to: c\n",
    );
    assert!(err.contains("declared twice"), "{err}");
}

#[test]
fn channel_names_are_validated() {
    for from in ["a.Out", "a.o/ut", "a.o.ut", "a.\"o ut\""] {
        let err = rejected(&format!(
            "agents:\n  a:\n    image: a:1\nwires:\n  - from: {from}\n    to: a\n"
        ));
        assert!(err.contains("channel name"), "{from}: {err}");
    }
}

#[test]
fn wire_schemas_are_checked_at_load() {
    for (schema, needle) in [
        ("{type: strng}", "unknown type"),
        (
            "{oneOf: [{type: string}]}",
            "unsupported schema keyword 'oneOf'",
        ),
        ("{$ref: \"#/x\"}", "unsupported schema keyword '$ref'"),
        (
            "{type: string, format: email}",
            "unsupported schema keyword 'format'",
        ),
        ("{type: string, pattern: \"(\"}", "invalid pattern"),
        ("{properties: {a: {type: [string, nope]}}}", "unknown type"),
    ] {
        let err = rejected(&format!(
            "agents:\n  a:\n    image: a:1\nwires:\n  - from: a.out\n    to: a\n    schema: {schema}\n"
        ));
        assert!(err.contains(needle), "{schema}: {err}");
    }
}

#[test]
fn loaded_wire_schemas_enforce_closed_objects_and_false() {
    let spec = ComposeSpec::parse(
        "agents:\n  a:\n    image: a:1\nwires:\n  - from: a.out\n    to: a\n    schema:\n      type: object\n      additionalProperties: false\n      properties:\n        topic: {type: [string, \"null\"]}\n        secret: false\n",
    )
    .unwrap();
    let schema = spec.wires[0].schema.as_ref().unwrap();
    let check = |v: serde_json::Value| qontain::spec::schema::validate(schema, &v);
    assert!(check(serde_json::json!({"topic": "x"})).is_empty());
    assert!(check(serde_json::json!({"topic": null})).is_empty());
    assert!(!check(serde_json::json!({"topic": 1})).is_empty());
    assert!(!check(serde_json::json!({"extra": 1})).is_empty());
    assert!(!check(serde_json::json!({"secret": "x"})).is_empty());
}

#[test]
fn services_become_validated_agent_specs() {
    let spec = ComposeSpec::parse(
        "agents:\n  worker:\n    image: qontain-test-oci-only:1\n    ports: [\"18080:080\"]\n    volumes: [\"/data:/data:ro\"]\n    outbound: [api.anthropic.com]\n    budget:\n      max_tool_calls: 3\n",
    )
    .unwrap();
    let agent = spec.agents["worker"].to_agent_spec("worker").unwrap();
    assert_eq!(agent.name, "worker");
    assert_eq!(agent.runtime.base, "qontain-test-oci-only:1");
    assert_eq!(
        agent.runtime.isolation,
        qontain::spec::agent::IsolationType::Container
    );
    assert_eq!(agent.port_args(), ["18080:80"]);
    assert_eq!(agent.volumes, ["/data:/data:ro"]);
    assert_eq!(agent.permissions.network.outbound, ["api.anthropic.com"]);
    assert_eq!(agent.budget.unwrap().max_tool_calls, Some(3));
    assert!(agent.entrypoint.is_empty(), "defers to the image's command");

    let err = spec.agents["worker"]
        .to_agent_spec("../worker")
        .unwrap_err()
        .to_string();
    assert!(err.contains("invalid agent name"), "{err}");
}

#[test]
fn absent_and_empty_outbound_and_tools_differ() {
    let compose = ComposeSpec::parse(
        "agents:\n  unset:\n    image: a\n  empty:\n    image: a\n    outbound: []\n    tools: []\n",
    )
    .unwrap();
    assert_eq!(compose.agents["unset"].outbound, None);
    assert_eq!(compose.agents["unset"].tools, None);
    assert_eq!(compose.agents["empty"].outbound, Some(vec![]));
    assert_eq!(compose.agents["empty"].tools, Some(vec![]));
    assert!(!compose.agents["empty"].accept_image_policy);
    // An explicit empty allowlist still has to cover the credentials.
    let err = rejected(
        "agents:\n  a:\n    image: a\n    outbound: []\n    credentials:\n      api.openai.com: {header: authorization, from_env: K}\n",
    );
    assert!(err.contains("outbound"), "{err}");
}

#[test]
fn startup_order_respects_dependencies() {
    let yaml = r#"
agents:
  c:
    image: c:latest
    depends_on: [b]
  a:
    image: a:latest
  b:
    image: b:latest
    depends_on: [a]
"#;
    let spec = ComposeSpec::parse(yaml).unwrap();
    let order = spec.startup_order().unwrap();

    let pos_a = order.iter().position(|x| x == "a").unwrap();
    let pos_b = order.iter().position(|x| x == "b").unwrap();
    let pos_c = order.iter().position(|x| x == "c").unwrap();

    assert!(pos_a < pos_b, "a must start before b");
    assert!(pos_b < pos_c, "b must start before c");
}

#[test]
fn startup_order_is_deterministic() {
    let yaml = r#"
agents:
  alpha:
    image: alpha:latest
  beta:
    image: beta:latest
  gamma:
    image: gamma:latest
    depends_on: [alpha, beta]
"#;
    let spec = ComposeSpec::parse(yaml).unwrap();

    let order1 = spec.startup_order().unwrap();
    let order2 = spec.startup_order().unwrap();
    assert_eq!(order1, order2);
}

#[test]
fn detect_circular_dependency() {
    let yaml = r#"
agents:
  a:
    image: a:latest
    depends_on: [b]
  b:
    image: b:latest
    depends_on: [a]
"#;
    assert!(rejected(yaml).contains("circular dependency"));
}

#[test]
fn detect_self_dependency() {
    let yaml = r#"
agents:
  a:
    image: a:latest
    depends_on: [a]
"#;
    let err = ComposeSpec::parse(yaml).unwrap_err();
    assert!(err.to_string().contains("cannot depend on itself"));
}

#[test]
fn reject_undefined_dependency() {
    let yaml = r#"
agents:
  a:
    image: a:latest
    depends_on: [nonexistent]
"#;
    let err = ComposeSpec::parse(yaml).unwrap_err();
    assert!(
        err.to_string()
            .contains("'nonexistent' which is not defined")
    );
}

#[rstest]
#[case::absent("    ports: [\"8080:8080\"]\n", "agent 'broken' must specify 'image'")]
#[case::blank("    image: \"  \"\n", "agent 'broken' has an empty 'image'")]
fn an_agent_without_an_image_is_refused_when_the_file_is_parsed(
    #[case] service: &str,
    #[case] message: &str,
) {
    let err = rejected(&format!("agents:\n  broken:\n{service}"));
    assert_eq!(err, message);
}

#[test]
fn reject_empty_agents() {
    let yaml = r#"
agents: {}
"#;
    let err = ComposeSpec::parse(yaml).unwrap_err();
    assert!(
        err.to_string()
            .contains("at least one agent must be defined")
    );
}

#[test]
fn networks_are_rejected_until_implemented() {
    let err = rejected("agents:\n  a:\n    image: a:latest\n    networks: [mine]\n");
    assert!(err.contains("not supported yet"), "{err}");
    let err =
        rejected("agents:\n  a:\n    image: a:latest\nnetworks:\n  mine:\n    internal: true\n");
    assert!(err.contains("not supported yet"), "{err}");
    // An empty map says nothing and is accepted.
    assert!(ComposeSpec::parse("agents:\n  a:\n    image: a:latest\nnetworks: {}\n").is_ok());
}

#[test]
fn reject_duplicate_host_ports_across_agents() {
    let yaml = r#"
agents:
  a:
    image: a:latest
    ports: ["8080:8080"]
  b:
    image: b:latest
    ports: ["8080:9090"]
"#;
    let err = ComposeSpec::parse(yaml).unwrap_err();
    assert!(err.to_string().contains("duplicate host port"));
}

#[test]
fn complex_dependency_graph() {
    // Diamond dependency: D depends on B and C, both depend on A
    let yaml = r#"
agents:
  d:
    image: d:latest
    depends_on: [b, c]
  c:
    image: c:latest
    depends_on: [a]
  b:
    image: b:latest
    depends_on: [a]
  a:
    image: a:latest
"#;
    let spec = ComposeSpec::parse(yaml).unwrap();
    let order = spec.startup_order().unwrap();

    let pos = |name: &str| order.iter().position(|x| x == name).unwrap();
    assert!(pos("a") < pos("b"));
    assert!(pos("a") < pos("c"));
    assert!(pos("b") < pos("d"));
    assert!(pos("c") < pos("d"));
}

#[test]
fn compose_from_file_nonexistent_fails() {
    let err = ComposeSpec::from_file("/nonexistent/compose.yaml").unwrap_err();
    assert!(err.to_string().contains("No such file"));
}

#[test]
fn reject_malformed_port_string_no_colon() {
    let yaml = r#"
agents:
  a:
    image: a:latest
    ports: ["8080"]
"#;
    let err = ComposeSpec::parse(yaml).unwrap_err();
    assert!(err.to_string().contains("expected format"));
}

#[test]
fn reject_non_numeric_host_port() {
    let yaml = r#"
agents:
  a:
    image: a:latest
    ports: ["abc:8080"]
"#;
    let err = ComposeSpec::parse(yaml).unwrap_err();
    assert!(err.to_string().contains("invalid host port"));
}

#[test]
fn reject_non_numeric_container_port() {
    let yaml = r#"
agents:
  a:
    image: a:latest
    ports: ["8080:xyz"]
"#;
    let err = ComposeSpec::parse(yaml).unwrap_err();
    assert!(err.to_string().contains("invalid container port"));
}

#[test]
fn compose_parses_entrypoint_and_healthcheck() {
    let yaml = r#"
agents:
  api:
    image: api:latest
    entrypoint: /run.sh
    healthcheck:
      endpoint: http://localhost:8080/health
"#;
    let spec = ComposeSpec::parse(yaml).unwrap();
    let api = &spec.agents["api"];
    assert_eq!(api.entrypoint.as_deref(), Some("/run.sh"));
    let hc = api.healthcheck.as_ref().unwrap();
    assert_eq!(hc.endpoint, "http://localhost:8080/health");
    // Defaults fill in
    assert_eq!(hc.interval_secs, 30);
    assert_eq!(hc.timeout_secs, 5);
    assert_eq!(hc.start_period_secs, 60);
}

#[test]
fn compose_entrypoint_and_healthcheck_default_to_none() {
    let yaml = r#"
agents:
  plain:
    image: plain:latest
"#;
    let spec = ComposeSpec::parse(yaml).unwrap();
    assert!(spec.agents["plain"].entrypoint.is_none());
    assert!(spec.agents["plain"].healthcheck.is_none());
}

#[test]
fn compose_parses_wires() {
    let yaml = r#"
agents:
  researcher:
    image: researcher:latest
  coder:
    image: coder:latest
wires:
  - from: researcher.findings
    to: coder
"#;
    let spec = ComposeSpec::parse(yaml).unwrap();
    assert_eq!(spec.wires.len(), 1);
    let (agent, channel) = spec.wires[0].source_parts().unwrap();
    assert_eq!(agent, "researcher");
    assert_eq!(channel, "findings");
    assert_eq!(spec.wires[0].to, "coder");
}

#[test]
fn the_wire_key_cannot_be_set_from_the_compose_file() {
    let e = rejected("agents:\n  a:\n    image: a\n    env: {QONTAIN_WIRE_KEY: guessable}\n");
    assert!(e.contains("set by qontain"), "{e}");
}

#[test]
fn wire_with_unknown_source_agent_fails_validation() {
    let yaml = r#"
agents:
  coder:
    image: coder:latest
wires:
  - from: ghost.findings
    to: coder
"#;
    assert!(ComposeSpec::parse(yaml).is_err());
}

#[test]
fn wire_with_unknown_destination_fails_validation() {
    let yaml = r#"
agents:
  researcher:
    image: researcher:latest
wires:
  - from: researcher.findings
    to: nobody
"#;
    assert!(ComposeSpec::parse(yaml).is_err());
}

#[test]
fn wire_without_channel_separator_fails_validation() {
    let yaml = r#"
agents:
  a:
    image: a:latest
  b:
    image: b:latest
wires:
  - from: a
    to: b
"#;
    assert!(ComposeSpec::parse(yaml).is_err());
}

#[test]
fn wire_schema_parses_from_yaml() {
    let yaml = r#"
agents:
  researcher:
    image: researcher:latest
  coder:
    image: coder:latest
wires:
  - from: researcher.findings
    to: coder
    schema:
      type: object
      required: [topic]
      properties:
        topic:
          type: string
"#;
    let spec = ComposeSpec::parse(yaml).unwrap();
    let schema = spec.wires[0].schema.as_ref().unwrap();
    assert_eq!(schema.get("type").and_then(|v| v.as_str()), Some("object"));
    // The parsed schema actually validates
    let errors = qontain::spec::schema::validate(schema, &serde_json::json!({"topic": "x"}));
    assert!(errors.is_empty());
    let errors = qontain::spec::schema::validate(schema, &serde_json::json!({}));
    assert!(!errors.is_empty());
}

#[test]
fn wire_without_schema_defaults_to_none() {
    let yaml = r#"
agents:
  a:
    image: a:latest
  b:
    image: b:latest
wires:
  - from: a.out
    to: b
"#;
    let spec = ComposeSpec::parse(yaml).unwrap();
    assert!(spec.wires[0].schema.is_none());
}

#[test]
fn replicas_greater_than_one_is_rejected() {
    let yaml = r#"
agents:
  worker:
    image: worker:latest
    replicas: 3
"#;
    let err = ComposeSpec::parse(yaml).unwrap_err().to_string();
    assert!(err.contains("replicas"), "unexpected error: {err}");
    assert!(err.contains("not yet supported"), "unexpected error: {err}");
}

#[test]
fn replicas_one_or_absent_is_accepted() {
    assert!(ComposeSpec::parse("agents:\n  a:\n    image: a:latest\n    replicas: 1\n").is_ok());
    assert!(ComposeSpec::parse("agents:\n  a:\n    image: a:latest\n").is_ok());
}

#[test]
fn relative_volumes_resolve_against_the_compose_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("qontain-compose.yaml");
    std::fs::write(
        &file,
        "agents:\n  a:\n    image: alpine:3.22\n    volumes:\n      - ./agents:/app:ro\n      - /abs:/abs\n      - /same\n",
    )
    .unwrap();
    let spec = ComposeSpec::from_file(file.to_str().unwrap()).unwrap();
    let base = std::fs::canonicalize(dir.path()).unwrap();
    assert_eq!(
        spec.agents["a"].volumes,
        vec![
            format!("{}/agents:/app:ro", base.display()),
            "/abs:/abs".to_string(),
            "/same".to_string(),
        ]
    );
}

#[rstest]
#[case::no_container_path("data", "must be absolute")]
#[case::empty_container_path("data:", "must be absolute")]
#[case::empty_host_path(":/data", "host path is empty")]
fn a_volume_resolution_cannot_make_an_invalid_mount_valid(
    #[case] volume: &str,
    #[case] message: &str,
) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("qontain-compose.yaml");
    std::fs::write(
        &file,
        format!("agents:\n  a:\n    image: alpine:3.22\n    volumes: [\"{volume}\"]\n"),
    )
    .unwrap();
    let err = ComposeSpec::from_file(file.to_str().unwrap())
        .unwrap_err()
        .to_string();
    assert!(err.contains(message), "{volume}: {err}");
}

#[test]
fn env_names_and_values_the_environment_cannot_hold_are_refused() {
    for (env, needle) in [
        ("{\"\": x}", "invalid env name"),
        ("{\"A=B\": x}", "invalid env name"),
        ("{\"A\\0B\": x}", "invalid env name"),
        ("{A: \"x\\0y\"}", "contains a NUL byte"),
    ] {
        let err = rejected(&format!("agents:\n  a:\n    image: a:1\n    env: {env}\n"));
        assert!(err.contains(needle), "{env}: {err}");
    }
}

#[test]
fn the_aggregate_cost_ceiling_is_validated() {
    let compose =
        ComposeSpec::parse("max_total_cost_usd: 2.5\nagents:\n  a:\n    image: a\n").unwrap();
    assert_eq!(compose.max_total_cost_usd, Some(2.5));
    for bad in ["0", "-1", ".nan", ".inf"] {
        let err = rejected(&format!(
            "max_total_cost_usd: {bad}\nagents:\n  a:\n    image: a\n"
        ));
        assert!(err.contains("max_total_cost_usd"), "{bad}: {err}");
    }
}

#[test]
fn record_is_metadata_or_full_and_images_cannot_lower_it() {
    use qontain::spec::{AgentSpec, RecordMode};
    let compose = ComposeSpec::parse(
        "agents:\n  a:\n    image: a\n    record: metadata\n  b:\n    image: b\n",
    )
    .unwrap();
    assert_eq!(compose.agents["a"].record, Some(RecordMode::Metadata));
    assert_eq!(
        compose.agents["b"].to_agent_spec("b").unwrap().record,
        RecordMode::Full
    );
    let e = rejected("agents:\n  a:\n    image: a\n    record: everything\n");
    assert!(e.contains("everything"), "{e}");

    let qontainfile = "name: a\nversion: \"1\"\nruntime:\n  base: alpine:3.22\nmodel: none\n\
                       entrypoint: run.sh\nrecord: metadata\n";
    assert_eq!(
        AgentSpec::parse(qontainfile).unwrap().record,
        RecordMode::Metadata
    );
    let config = serde_json::to_vec(&AgentSpec::parse(qontainfile).unwrap()).unwrap();
    let from_image = AgentSpec::from_image_config("a:1", &config).unwrap();
    assert_eq!(from_image.record, RecordMode::Full);

    let broker = qontain::spec::broker::BrokerConfig::parse(
        "agents:\n  - name: a\n    source_ips: [10.0.0.1]\n    record: metadata\n",
    )
    .unwrap();
    assert_eq!(broker.agents[0].record, RecordMode::Metadata);
}

#[test]
fn dependency_cycles_are_refused_when_the_file_is_parsed() {
    let err = ComposeSpec::parse(
        "agents:\n  a:\n    image: a\n    depends_on: [b]\n  b:\n    image: b\n    depends_on: [c]\n  c:\n    image: c\n    depends_on: [a]\n",
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("circular dependency"), "{err}");
}

fn error_of<T>(result: anyhow::Result<T>) -> String {
    match result {
        Ok(_) => "(accepted)".to_string(),
        Err(e) => format!("{e:#}"),
    }
}

/// The message of every kind of compose mistake, reviewed in
/// tests/snapshots/spec_compose__parse_errors.snap.
#[test]
fn every_compose_mistake_has_the_reviewed_message() {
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
    let mut report = String::new();
    for (name, yaml) in &compose_cases {
        report.push_str(&format!(
            "## {name}\n{}\n\n",
            error_of(ComposeSpec::parse(yaml).and_then(|spec| spec.startup_order()))
        ));
    }
    insta::assert_snapshot!("parse_errors", report);
}

/// Compose resolves `image:` in the local agent image store first: a built
/// image starts from its own spec with the compose fields on top, and its
/// own grants are refused unless accepted.
#[test]
fn compose_starts_from_a_local_agent_image_and_applies_its_own_fields() {
    let home = isolated_home();
    let context = tempfile::tempdir().unwrap();
    let file = context.path().join("Qontainfile.yaml");
    std::fs::write(
        &file,
        "name: imaged\nversion: \"2.0\"\nruntime:\n  base: python:3.12-slim\n  isolation: microvm\n\
         model: none\ntools: [search]\npermissions:\n  network:\n    outbound: [api.anthropic.com]\n\
         budget:\n  max_tool_calls: 5\nentrypoint: agent.py\n",
    )
    .unwrap();
    std::fs::write(context.path().join("agent.py"), "#!/usr/bin/env python3\n").unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_qontain"))
        .env("HOME", home)
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .arg("build")
        .arg("--file")
        .arg(&file)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let compose = ComposeSpec::parse(
        "agents:\n  from-image:\n    image: imaged:2.0\n    budget: {max_tool_calls: 1}\n\
         \x20   accept_image_policy: true\n\
         \x20 overridden:\n    image: imaged:2.0\n    isolation: container\n    tools: [calc]\n\
         \x20   outbound: [api.openai.com]\n  plain:\n    image: python:3.12-slim\n\
         \x20 unaccepted:\n    image: imaged:2.0\n\
         \x20 tools-inherited:\n    image: imaged:2.0\n    outbound: []\n\
         \x20 narrowed:\n    image: imaged:2.0\n    outbound: []\n    tools: []\n",
    )
    .unwrap();

    let err = compose.agents["unaccepted"]
        .to_agent_spec("unaccepted")
        .unwrap_err()
        .to_string();
    for needle in [
        "imaged:2.0",
        "[api.anthropic.com]",
        "tools [search]",
        "max_tool_calls=5",
        "Set `outbound:` and `tools:`",
        "accept_image_policy: true",
    ] {
        assert!(err.contains(needle), "{needle}: {err}");
    }
    let err = compose.agents["tools-inherited"]
        .to_agent_spec("tools-inherited")
        .unwrap_err()
        .to_string();
    assert!(err.contains("Set `tools:` on the service"), "{err}");
    assert!(err.contains("outbound hosts []"), "{err}");
    let spec = compose.agents["narrowed"]
        .to_agent_spec("narrowed")
        .unwrap();
    assert!(spec.permissions.network.outbound.is_empty());
    assert!(spec.broker_tools().is_empty());

    let spec = compose.agents["from-image"]
        .to_agent_spec("from-image")
        .unwrap();
    assert_eq!(spec.name, "from-image");
    assert_eq!(spec.runtime.isolation, IsolationType::MicroVM);
    assert_eq!(spec.entrypoint, "/app/agent.py");
    assert!(
        spec.volumes.iter().any(|v| v.ends_with(":/app:ro")),
        "{:?}",
        spec.volumes
    );
    assert_eq!(spec.broker_tools(), vec!["search"]);
    assert_eq!(spec.permissions.network.outbound, vec!["api.anthropic.com"]);
    assert_eq!(spec.budget.unwrap().max_tool_calls, Some(1));

    let spec = compose.agents["overridden"]
        .to_agent_spec("overridden")
        .unwrap();
    assert_eq!(spec.runtime.isolation, IsolationType::Container);
    assert_eq!(spec.broker_tools(), vec!["calc"]);
    assert_eq!(spec.permissions.network.outbound, vec!["api.openai.com"]);
    assert_eq!(spec.budget.unwrap().max_tool_calls, Some(5));

    let spec = compose.agents["plain"].to_agent_spec("plain").unwrap();
    assert_eq!(spec.runtime.base, "python:3.12-slim");
    assert_eq!(spec.runtime.isolation, IsolationType::Container);
    assert!(spec.volumes.is_empty());
}

#[test]
fn a_services_mcp_servers_reach_its_agent_spec() {
    let compose = ComposeSpec::parse(
        "agents:\n  researcher:\n    image: qontain-test-oci-only:1\n    outbound: [api.anthropic.com]\n    \
         mcp:\n      issues:\n        url: https://mcp.example.com/mcp\n        \
         credential: {header: authorization, scheme: Bearer, from_env: ISSUES_MCP_TOKEN}\n        \
         tools: [search_issues, get_issue]\n",
    )
    .unwrap();
    let agent = compose.agents["researcher"]
        .to_agent_spec("researcher")
        .unwrap();
    let server = &agent.permissions.mcp["issues"];
    assert_eq!(server.tool_names(), ["search_issues", "get_issue"]);
    assert_eq!(
        server.credential.as_ref().unwrap().from_env.as_deref(),
        Some("ISSUES_MCP_TOKEN")
    );
}

#[rstest]
#[case::covered_by_outbound(
    "    outbound: [mcp.example.com]\n    mcp:\n      issues: {url: \"https://mcp.example.com/mcp\"}\n",
    "outbound entry mcp.example.com"
)]
#[case::a_bad_server_name(
    "    mcp:\n      Issues: {url: \"https://mcp.example.com/mcp\"}\n",
    "server name"
)]
#[case::a_pin(
    "    mcp:\n      issues: {url: \"https://mcp.example.com/mcp\", tools: [{name: a, sha256: ab}]}\n",
    "not supported yet"
)]
fn a_services_mcp_server_the_broker_cannot_relay_is_refused(
    #[case] service: &str,
    #[case] says: &str,
) {
    let err = rejected(&format!("agents:\n  a:\n    image: a\n{service}"));
    assert!(err.starts_with("agent 'a': mcp: "), "{err}");
    assert!(err.contains(says), "{err}");
}
