use qontain::spec::AgentSpec;
use qontain::spec::agent::{IsolationType, PortProtocol};

#[test]
fn parse_valid_minimal_spec() {
    let yaml = r#"
name: test-agent
version: "1.0"
runtime:
  base: python:3.12
model: claude-sonnet-4-6
entrypoint: agent.py
"#;
    let spec = AgentSpec::parse(yaml).unwrap();
    assert_eq!(spec.name, "test-agent");
    assert_eq!(spec.version, "1.0");
    assert_eq!(spec.model, "claude-sonnet-4-6");
    assert_eq!(spec.entrypoint, "agent.py");
    assert_eq!(spec.runtime.base, "python:3.12");
    assert_eq!(spec.runtime.isolation, IsolationType::MicroVM);
    assert_eq!(spec.runtime.resources.memory, "512m");
    assert_eq!(spec.runtime.resources.cpus, 1.0);
    assert!(!spec.runtime.resources.gpu);
}

#[test]
fn parse_full_spec_with_all_fields() {
    let yaml = r#"
name: my-agent
version: "0.1.0"
description: "A test agent"
runtime:
  base: python:3.12-slim
  isolation: container
  resources:
    memory: 1g
    cpus: 2.0
    gpu: true
model: gpt-4o
tools:
  - web-search
  - file-editor
ports:
  - host: 8080
    container: 8080
    protocol: http
    label: api
  - host: 9090
    container: 9090
    protocol: grpc
permissions:
  network:
    outbound:
      - api.openai.com
      - api.anthropic.com
    deny_all_except_ports: true
  filesystem:
    read: [/data]
    write: [/output]
  tools_allowed:
    - web-search
budget:
  max_tokens: 50000
  max_cost_usd: 1.50
  max_duration_secs: 3600
  max_tool_calls: 100
  on_exceed: pause
env:
  MODE: prod
volumes:
  - ./data:/data
entrypoint: main.py
healthcheck:
  endpoint: http://localhost:8080/health
  interval_secs: 10
  timeout_secs: 3
"#;
    let spec = AgentSpec::parse(yaml).unwrap();
    assert_eq!(spec.description, "A test agent");
    assert_eq!(spec.runtime.isolation, IsolationType::Container);
    assert_eq!(spec.runtime.resources.memory, "1g");
    assert_eq!(spec.runtime.resources.cpus, 2.0);
    assert!(spec.runtime.resources.gpu);
    assert_eq!(spec.tools.len(), 2);
    assert_eq!(spec.ports.len(), 2);
    assert_eq!(spec.ports[0].protocol, PortProtocol::Http);
    assert_eq!(spec.ports[1].protocol, PortProtocol::Grpc);
    assert_eq!(spec.permissions.network.outbound.len(), 2);
    assert!(spec.permissions.network.deny_all_except_ports);
    assert_eq!(spec.permissions.filesystem.read, vec!["/data"]);
    assert_eq!(spec.permissions.tools_allowed, vec!["web-search"]);
    let budget = spec.budget.unwrap();
    assert_eq!(budget.max_tokens, Some(50000));
    assert_eq!(budget.max_cost_usd, Some(1.50));
    assert_eq!(budget.on_exceed, qontain::spec::BudgetAction::Pause);
    assert_eq!(spec.env.get("MODE").unwrap(), "prod");
    assert_eq!(spec.healthcheck.unwrap().interval_secs, 10);
}

#[test]
fn reject_empty_name() {
    let yaml = r#"
name: ""
version: "1.0"
runtime:
  base: python:3.12
model: claude-sonnet-4-6
entrypoint: agent.py
"#;
    let err = AgentSpec::parse(yaml).unwrap_err();
    assert!(err.to_string().contains("Agent name is required"));
}

#[test]
fn reject_name_with_invalid_characters() {
    let yaml = r#"
name: "my agent/bad"
version: "1.0"
runtime:
  base: python:3.12
model: test-model
entrypoint: agent.py
"#;
    let err = AgentSpec::parse(yaml).unwrap_err();
    assert!(err.to_string().contains("alphanumeric"));
}

#[test]
fn reject_name_too_long() {
    let long_name = "a".repeat(64);
    let yaml = format!(
        r#"
name: "{}"
version: "1.0"
runtime:
  base: python:3.12
model: test-model
entrypoint: agent.py
"#,
        long_name
    );
    let err = AgentSpec::parse(&yaml).unwrap_err();
    assert!(err.to_string().contains("63 characters"));
}

#[test]
fn reject_empty_model() {
    let yaml = r#"
name: test-agent
version: "1.0"
runtime:
  base: python:3.12
model: ""
entrypoint: agent.py
"#;
    let err = AgentSpec::parse(yaml).unwrap_err();
    assert!(err.to_string().contains("Model is required"));
}

#[test]
fn reject_empty_entrypoint() {
    let yaml = r#"
name: test-agent
version: "1.0"
runtime:
  base: python:3.12
model: test-model
entrypoint: ""
"#;
    let err = AgentSpec::parse(yaml).unwrap_err();
    assert!(err.to_string().contains("Entrypoint is required"));
}

#[test]
fn entrypoints_may_be_binaries_without_an_extension() {
    for entrypoint in ["agent_no_ext", "/usr/local/bin/agent", "agent.py"] {
        let yaml = format!(
            "name: test-agent\nversion: \"1.0\"\nruntime:\n  base: python:3.12\nmodel: test-model\nentrypoint: {entrypoint}\n"
        );
        AgentSpec::parse(&yaml).unwrap_or_else(|e| panic!("{entrypoint}: {e}"));
    }
}

#[test]
fn reject_duplicate_host_ports() {
    let yaml = r#"
name: test-agent
version: "1.0"
runtime:
  base: python:3.12
model: test-model
ports:
  - host: 8080
    container: 8080
  - host: 8080
    container: 9090
entrypoint: agent.py
"#;
    let err = AgentSpec::parse(yaml).unwrap_err();
    assert!(err.to_string().contains("Duplicate host port: 8080"));
}

#[test]
fn reject_zero_host_port() {
    let yaml = r#"
name: test-agent
version: "1.0"
runtime:
  base: python:3.12
model: test-model
ports:
  - host: 0
    container: 8080
entrypoint: agent.py
"#;
    let err = AgentSpec::parse(yaml).unwrap_err();
    assert!(err.to_string().contains("Host port cannot be 0"));
}

#[test]
fn reject_zero_token_budget() {
    let yaml = r#"
name: test-agent
version: "1.0"
runtime:
  base: python:3.12
model: test-model
budget:
  max_tokens: 0
entrypoint: agent.py
"#;
    let err = AgentSpec::parse(yaml).unwrap_err();
    assert!(
        err.to_string()
            .contains("max_tokens must be greater than 0")
    );
}

#[test]
fn reject_negative_cost_budget() {
    let yaml = r#"
name: test-agent
version: "1.0"
runtime:
  base: python:3.12
model: test-model
budget:
  max_cost_usd: -1.0
entrypoint: agent.py
"#;
    let err = AgentSpec::parse(yaml).unwrap_err();
    assert!(err.to_string().contains("max_cost_usd must be positive"));
}

#[test]
fn accept_valid_agent_names() {
    for name in ["agent-1", "my_agent", "Agent123", "a", "a-b-c_d"] {
        let yaml = format!(
            r#"
name: "{}"
version: "1.0"
runtime:
  base: python:3.12
model: test-model
entrypoint: agent.py
"#,
            name
        );
        assert!(AgentSpec::parse(&yaml).is_ok(), "Failed for name: {}", name);
    }
}

#[test]
fn defaults_are_applied_correctly() {
    let yaml = r#"
name: test-agent
version: "1.0"
runtime:
  base: python:3.12
model: test-model
entrypoint: agent.py
"#;
    let spec = AgentSpec::parse(yaml).unwrap();
    assert!(spec.permissions.network.deny_all_except_ports);
    assert_eq!(spec.runtime.isolation, IsolationType::MicroVM);
    assert_eq!(spec.runtime.resources.memory, "512m");
    assert_eq!(spec.runtime.resources.cpus, 1.0);
    assert!(spec.tools.is_empty());
    assert!(spec.ports.is_empty());
    assert!(spec.budget.is_none());
}

#[test]
fn reject_zero_container_port() {
    let yaml = r#"
name: test-agent
version: "1.0"
runtime:
  base: python:3.12
model: test-model
ports:
  - host: 8080
    container: 0
entrypoint: agent.py
"#;
    let err = AgentSpec::parse(yaml).unwrap_err();
    assert!(err.to_string().contains("Container port cannot be 0"));
}

#[test]
fn from_image_runs_the_build_context_from_app() {
    // The only test in this binary that reads HOME.
    let home = tempfile::tempdir().unwrap().keep();
    unsafe { std::env::set_var("HOME", &home) };
    let context = tempfile::tempdir().unwrap();
    std::fs::write(context.path().join("agent.py"), "#!/usr/bin/env python3\n").unwrap();
    let spec = AgentSpec::parse(
        r#"
name: imaged
version: "1.0"
runtime:
  base: python:3.12-slim
model: none
volumes:
  - /data:/data
entrypoint: agent.py
"#,
    )
    .unwrap();
    qontain::runtime::image::agent_image_store()
        .unwrap()
        .build(
            "imaged:1.0",
            &serde_json::to_vec(&spec).unwrap(),
            context.path(),
        )
        .unwrap();

    let loaded = AgentSpec::from_image("imaged:1.0").unwrap();
    assert_eq!(loaded.entrypoint, "/app/agent.py");
    assert_eq!(loaded.workdir.as_deref(), Some("/app"));
    assert_eq!(loaded.volumes[0], "/data:/data");
    let (app, target, read_only) = qontain::spec::agent::parse_volume(&loaded.volumes[1]);
    assert_eq!((target.as_str(), read_only), ("/app", true));
    assert!(std::path::Path::new(&app).join("agent.py").exists());

    let err = AgentSpec::from_image("missing:1").unwrap_err().to_string();
    assert!(err.contains("qontain pull"), "{err}");
}

#[test]
fn parse_volume_reads_the_read_only_flag() {
    use qontain::spec::agent::parse_volume;
    assert_eq!(parse_volume("/h:/c"), ("/h".into(), "/c".into(), false));
    assert_eq!(parse_volume("/h:/c:ro"), ("/h".into(), "/c".into(), true));
    assert_eq!(parse_volume("/h:/c:rw"), ("/h".into(), "/c".into(), false));
    assert_eq!(parse_volume("/h"), ("/h".into(), "/h".into(), false));
}

#[test]
fn healthcheck_defaults_applied() {
    let yaml = r#"
name: test-agent
version: "1.0"
runtime:
  base: python:3.12
model: test-model
entrypoint: agent.py
healthcheck:
  endpoint: http://localhost:8080/health
"#;
    let spec = AgentSpec::parse(yaml).unwrap();
    let hc = spec.healthcheck.unwrap();
    assert_eq!(hc.interval_secs, 30);
    assert_eq!(hc.timeout_secs, 5);
}

#[test]
fn from_file_nonexistent_returns_error() {
    let err = AgentSpec::from_file("/nonexistent/path/Qontainfile.yaml").unwrap_err();
    assert!(err.to_string().contains("No such file"));
}

#[test]
fn deny_all_except_ports_defaults_to_true_in_partial_network_block() {
    let yaml = r#"
name: test-agent
version: "1.0"
runtime:
  base: python:3.12
model: test-model
permissions:
  network:
    outbound:
      - api.example.com
entrypoint: agent.py
"#;
    let spec = AgentSpec::parse(yaml).unwrap();
    // deny_all_except_ports should default to true even when only outbound is specified
    assert!(spec.permissions.network.deny_all_except_ports);
}

#[test]
fn example_qontainfiles_parse() {
    for path in [
        "examples/Qontainfile.yaml",
        "examples/hello-agent/Qontainfile.yaml",
    ] {
        let spec = AgentSpec::from_file(path).unwrap_or_else(|e| panic!("{path}: {e:#}"));
        spec.validate().unwrap_or_else(|e| panic!("{path}: {e:#}"));
    }
}
