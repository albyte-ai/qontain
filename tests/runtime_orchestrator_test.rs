use qontain::runtime::orchestrator::Orchestrator;
use qontain::spec::ComposeSpec;
use qontain::spec::agent::IsolationType;

extern crate libc;

fn ensure_mock_mode() {
    unsafe {
        std::env::set_var("QONTAIN_MOCK_RUNTIME", "1");
    }
}

#[tokio::test]
async fn orchestrator_new_succeeds() {
    ensure_mock_mode();
    assert!(Orchestrator::new().await.is_ok());
}

#[tokio::test]
async fn up_detached_starts_all_agents() {
    ensure_mock_mode();
    let orchestrator = Orchestrator::new().await.unwrap();
    let compose = ComposeSpec::parse(
        r#"
agents:
  alpha:
    image: alpha:latest
    ports: ["8080:8080"]
  beta:
    image: beta:latest
    ports: ["8081:8080"]
    depends_on: [alpha]
"#,
    )
    .unwrap();

    let result = orchestrator.up(&compose, true).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn up_single_agent() {
    ensure_mock_mode();
    let orchestrator = Orchestrator::new().await.unwrap();
    let compose = ComposeSpec::parse(
        r#"
agents:
  solo:
    image: solo:latest
"#,
    )
    .unwrap();

    assert!(orchestrator.up(&compose, true).await.is_ok());
}

#[tokio::test]
async fn down_succeeds() {
    ensure_mock_mode();
    let orchestrator = Orchestrator::new().await.unwrap();
    let compose = ComposeSpec::parse(
        r#"
agents:
  a:
    image: a:latest
  b:
    image: b:latest
    depends_on: [a]
"#,
    )
    .unwrap();

    assert!(orchestrator.down(&compose).await.is_ok());
}

#[tokio::test]
async fn status_succeeds() {
    ensure_mock_mode();
    let orchestrator = Orchestrator::new().await.unwrap();
    let compose = ComposeSpec::parse(
        r#"
agents:
  web:
    image: web:latest
    ports: ["8080:8080"]
  worker:
    build: ./worker
"#,
    )
    .unwrap();

    assert!(orchestrator.status(&compose).await.is_ok());
}

#[tokio::test]
async fn up_with_build_source_agents() {
    ensure_mock_mode();
    let orchestrator = Orchestrator::new().await.unwrap();
    let compose = ComposeSpec::parse(
        r#"
agents:
  local-agent:
    build: ./my-agent
    ports: ["9000:9000"]
"#,
    )
    .unwrap();

    assert!(orchestrator.up(&compose, true).await.is_ok());
}

#[tokio::test]
async fn up_respects_dependency_order() {
    ensure_mock_mode();
    let orchestrator = Orchestrator::new().await.unwrap();
    let compose = ComposeSpec::parse(
        r#"
agents:
  c:
    image: c:latest
    depends_on: [b]
  b:
    image: b:latest
    depends_on: [a]
  a:
    image: a:latest
"#,
    )
    .unwrap();

    // Should not panic — dependencies are resolved correctly
    assert!(orchestrator.up(&compose, true).await.is_ok());
}

#[tokio::test(flavor = "current_thread")]
#[ignore] // Run with: cargo test -- --ignored (sends SIGINT to process)
async fn up_non_detach_returns_on_sigint() {
    let orchestrator = Orchestrator::new().await.unwrap();
    let compose = ComposeSpec::parse(
        r#"
agents:
  a:
    image: a:latest
"#,
    )
    .unwrap();

    let handle = tokio::spawn(async move { orchestrator.up(&compose, false).await });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    unsafe {
        libc::raise(libc::SIGINT);
    }

    let result = handle.await.unwrap();
    assert!(result.is_ok());
}

#[test]
fn build_agent_spec_carries_service_config_through() {
    let compose = ComposeSpec::parse(
        r#"
agents:
  worker:
    image: worker:v2
    ports: ["9000:8080"]
    tools: [web-search, terminal]
    volumes: ["./data:/data"]
    entrypoint: /start.sh
    budget:
      max_tokens: 1000
      max_cost_usd: 0.10
    healthcheck:
      endpoint: http://localhost:9000/health
      interval_secs: 2
      start_period_secs: 20
"#,
    )
    .unwrap();

    let service = &compose.agents["worker"];
    let spec = Orchestrator::build_agent_spec("worker", service).unwrap();

    assert_eq!(spec.name, "worker");
    assert_eq!(spec.runtime.base, "worker:v2");
    assert_eq!(spec.tools, vec!["web-search", "terminal"]);
    assert_eq!(spec.volumes, vec!["./data:/data"]);
    assert_eq!(spec.entrypoint, "/start.sh");

    let budget = spec.budget.expect("budget must carry through");
    assert_eq!(budget.max_tokens, Some(1000));

    let hc = spec.healthcheck.expect("healthcheck must carry through");
    assert_eq!(hc.endpoint, "http://localhost:9000/health");
    assert_eq!(hc.interval_secs, 2);
    assert_eq!(hc.start_period_secs, 20);
}

#[test]
fn build_agent_spec_defaults_when_service_is_minimal() {
    let compose = ComposeSpec::parse(
        r#"
agents:
  minimal:
    image: minimal:latest
"#,
    )
    .unwrap();

    let spec = Orchestrator::build_agent_spec("minimal", &compose.agents["minimal"]).unwrap();
    // Empty entrypoint defers to the image's own CMD/ENTRYPOINT
    assert_eq!(spec.entrypoint, "");
    assert!(spec.budget.is_none());
    assert!(spec.healthcheck.is_none());
    assert!(spec.tools.is_empty());
}

#[test]
fn build_agent_spec_uses_build_path_when_no_image() {
    let compose = ComposeSpec::parse(
        r#"
agents:
  local:
    build: ./my-agent
"#,
    )
    .unwrap();

    let spec = Orchestrator::build_agent_spec("local", &compose.agents["local"]).unwrap();
    assert_eq!(spec.runtime.base, "./my-agent");
}

#[tokio::test]
async fn up_with_budget_agents_in_mock_mode() {
    ensure_mock_mode();
    let orchestrator = Orchestrator::new().await.unwrap();
    let compose = ComposeSpec::parse(
        r#"
agents:
  budgeted:
    image: budgeted:latest
    budget:
      max_tokens: 500
      max_duration_secs: 60
"#,
    )
    .unwrap();

    // Detached: budgets are declared but monitor is skipped with a warning
    assert!(orchestrator.up(&compose, true).await.is_ok());
}

#[tokio::test]
async fn wait_ready_returns_immediately_when_nothing_depends_on_agent() {
    let compose = ComposeSpec::parse(
        r#"
agents:
  loner:
    image: loner:latest
    ports: ["18099:8080"]
"#,
    )
    .unwrap();

    // No healthcheck and nothing depends on it: no waiting at all,
    // even though nothing listens on the port.
    let deps = std::collections::HashSet::new();
    let result = Orchestrator::wait_ready("loner", &compose.agents["loner"], &deps).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn wait_ready_gates_on_port_for_depended_upon_agent() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let yaml = format!(
        r#"
agents:
  upstream:
    image: upstream:latest
    ports: ["{port}:8080"]
  downstream:
    image: downstream:latest
    depends_on: [upstream]
"#
    );
    let compose = ComposeSpec::parse(&yaml).unwrap();

    let mut deps = std::collections::HashSet::new();
    deps.insert("upstream");

    // Port is already accepting connections -> resolves quickly
    let result = Orchestrator::wait_ready("upstream", &compose.agents["upstream"], &deps).await;
    drop(listener);
    assert!(result.is_ok());
}

#[tokio::test]
async fn wait_ready_uses_explicit_healthcheck_when_declared() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
        let app = axum::Router::new().route("/health", axum::routing::get(|| async { "ok" }));
        axum::serve(listener, app).await.unwrap();
    });

    let yaml = format!(
        r#"
agents:
  checked:
    image: checked:latest
    healthcheck:
      endpoint: http://127.0.0.1:{port}/health
      interval_secs: 1
      start_period_secs: 5
"#
    );
    let compose = ComposeSpec::parse(&yaml).unwrap();

    let deps = std::collections::HashSet::new();
    let result = Orchestrator::wait_ready("checked", &compose.agents["checked"], &deps).await;
    assert!(result.is_ok());
    server.abort();
}

#[tokio::test]
async fn wait_ready_fails_when_healthcheck_never_passes() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let yaml = format!(
        r#"
agents:
  sick:
    image: sick:latest
    healthcheck:
      endpoint: http://127.0.0.1:{port}/health
      interval_secs: 1
      start_period_secs: 1
"#
    );
    let compose = ComposeSpec::parse(&yaml).unwrap();

    let deps = std::collections::HashSet::new();
    let result = Orchestrator::wait_ready("sick", &compose.agents["sick"], &deps).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn start_broker_wires_and_serves_from_compose() {
    // Isolated HOME so the event log and usage store don't touch ~/.qontain.
    // Kept, not deleted on drop: HOME is process-wide and tests in this file
    // run in parallel, so others may still be using it after this test ends.
    let home = tempfile::tempdir().unwrap().keep();
    unsafe {
        std::env::set_var("HOME", &home);
    }

    let compose = ComposeSpec::parse(
        r#"
agents:
  researcher:
    image: researcher:latest
    ports: ["18201:8080"]
  coder:
    image: coder:latest
    ports: ["18202:8080"]
wires:
  - from: researcher.findings
    to: coder
"#,
    )
    .unwrap();

    let (_broker, port) = Orchestrator::start_broker(&compose, None).await.unwrap();
    assert!(port > 0);

    // The broker is live and healthy
    let resp = reqwest::get(format!("http://127.0.0.1:{}/healthz", port))
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // The flight recorder file exists under this HOME
    let events_dir = home.join(".qontain").join("events");
    let count = std::fs::read_dir(&events_dir).unwrap().count();
    assert_eq!(count, 1);
}

#[test]
fn build_agent_spec_honours_compose_isolation() {
    let compose = ComposeSpec::parse(
        r#"
agents:
  sandboxed:
    image: alpine:3.22
    isolation: microvm
  plain:
    image: alpine:3.22
"#,
    )
    .unwrap();
    let vm = Orchestrator::build_agent_spec("sandboxed", &compose.agents["sandboxed"]).unwrap();
    assert_eq!(vm.runtime.isolation, IsolationType::MicroVM);
    let plain = Orchestrator::build_agent_spec("plain", &compose.agents["plain"]).unwrap();
    assert_eq!(plain.runtime.isolation, IsolationType::Container);
}

#[test]
fn reset_run_budgets_zeroes_only_the_run_agents() {
    let dir = tempfile::tempdir().unwrap();
    let usage =
        qontain::state::usage::UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    usage.record("worker", 100, 50, 0.25, 0, 0).unwrap();
    usage.record_tool_call("worker").unwrap();
    usage.record("bystander", 7, 0, 0.0, 0, 0).unwrap();

    Orchestrator::reset_run_budgets(&usage, &["worker".to_string()]).unwrap();

    let worker = usage.get("worker").unwrap();
    assert_eq!(worker.total_tokens(), 0);
    assert_eq!(worker.tool_calls, 0);
    assert_eq!(usage.get("bystander").unwrap().prompt_tokens, 7);
}

#[test]
fn health_endpoint_paths_resolve_to_the_first_published_port() {
    use qontain::runtime::orchestrator::health_url;
    assert_eq!(
        health_url("/health", Some(18300)).unwrap(),
        "http://127.0.0.1:18300/health"
    );
    assert_eq!(
        health_url("http://localhost:9000/ready", Some(18300)).unwrap(),
        "http://localhost:9000/ready"
    );
    assert!(health_url("/health", None).is_err());
}

#[tokio::test]
async fn agent_policies_register_by_sandbox_address_and_end_the_wait() {
    use qontain::network::broker::{AgentPolicy, EgressBroker};
    use qontain::state::AgentState;
    let dir = tempfile::tempdir().unwrap();
    let usage = qontain::state::usage::UsageStore::with_path(dir.path().join("u.json")).unwrap();
    let broker = std::sync::Arc::new(EgressBroker::new_insecure_for_tests(usage));
    let (addr, bound) = broker
        .bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });
    let policy = || AgentPolicy {
        agent_name: "solo".into(),
        source_ips: vec![],
        allowed_hosts: vec!["api.anthropic.com".into()],
        budget: None,
        tools_allowed: vec![],
    };
    let state = |ip: Option<&str>| AgentState {
        id: "id".into(),
        name: "solo".into(),
        image: "alpine".into(),
        pid: 0,
        ports: vec![],
        started_at: String::new(),
        isolation: "native".into(),
        cgroup_path: None,
        container_ip: ip.map(String::from),
    };
    let client = reqwest::Client::new();
    let url = format!("http://{addr}/egress/example.com/x");

    // No address known: nothing is registered, and the wait still ends.
    broker.expect_registration();
    Orchestrator::register_agent_policy(&broker, Some(state(None)), policy()).await;
    let started = std::time::Instant::now();
    let body = client
        .post(&url)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(body.contains("unknown source"), "{body}");
    assert!(started.elapsed() < std::time::Duration::from_secs(1));

    broker.expect_registration();
    Orchestrator::register_agent_policy(&broker, Some(state(Some("127.0.0.1"))), policy()).await;
    let body = client
        .post(&url)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(body.contains("allowlist"), "{body}");
}
