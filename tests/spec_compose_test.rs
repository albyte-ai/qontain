use qontain::spec::ComposeSpec;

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
networks:
  agent-net:
    driver: bridge
    internal: true
"#;
    let spec = ComposeSpec::parse(yaml).unwrap();
    assert_eq!(spec.agents.len(), 2);
    assert!(spec.agents.contains_key("researcher"));
    assert!(spec.agents.contains_key("coder"));
    assert_eq!(spec.networks.len(), 1);
    assert!(spec.networks["agent-net"].internal);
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
    let spec = ComposeSpec::parse(yaml).unwrap();
    let err = spec.startup_order().unwrap_err();
    assert!(err.to_string().contains("Circular dependency"));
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

#[test]
fn reject_agent_without_image_or_build() {
    let yaml = r#"
agents:
  broken:
    ports: ["8080:8080"]
"#;
    let err = ComposeSpec::parse(yaml).unwrap_err();
    assert!(
        err.to_string()
            .contains("must specify either 'image' or 'build'")
    );
}

#[test]
fn reject_empty_agents() {
    let yaml = r#"
agents: {}
"#;
    let err = ComposeSpec::parse(yaml).unwrap_err();
    assert!(
        err.to_string()
            .contains("At least one agent must be defined")
    );
}

#[test]
fn reject_undefined_network_reference() {
    let yaml = r#"
agents:
  a:
    image: a:latest
    networks: [nonexistent]
networks: {}
"#;
    let err = ComposeSpec::parse(yaml).unwrap_err();
    assert!(
        err.to_string()
            .contains("network 'nonexistent' which is not defined")
    );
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
    assert!(err.to_string().contains("Duplicate host port"));
}

#[test]
fn accept_build_instead_of_image() {
    let yaml = r#"
agents:
  local:
    build: ./my-agent
    ports: ["8080:8080"]
"#;
    let spec = ComposeSpec::parse(yaml).unwrap();
    assert_eq!(spec.agents["local"].build, Some("./my-agent".to_string()));
    assert_eq!(spec.agents["local"].image, None);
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
fn network_defaults_to_bridge_driver() {
    let yaml = r#"
agents:
  a:
    image: a:latest
    networks: [my-net]
networks:
  my-net:
    internal: true
"#;
    let spec = ComposeSpec::parse(yaml).unwrap();
    assert_eq!(spec.networks["my-net"].driver, "bridge");
    assert!(spec.networks["my-net"].internal);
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
    assert!(err.to_string().contains("Invalid host port"));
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
    assert!(err.to_string().contains("Invalid container port"));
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
        "agents:\n  a:\n    image: alpine:3.22\n    volumes:\n      - ./agents:/app:ro\n      - data\n      - /abs:/abs\n",
    )
    .unwrap();
    let spec = ComposeSpec::from_file(file.to_str().unwrap()).unwrap();
    let base = std::fs::canonicalize(dir.path()).unwrap();
    assert_eq!(
        spec.agents["a"].volumes,
        vec![
            format!("{}/agents:/app:ro", base.display()),
            format!("{}/data", base.display()),
            "/abs:/abs".to_string(),
        ]
    );
}
