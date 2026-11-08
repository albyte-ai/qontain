//! Orchestrator behaviour against a recording runtime: what is started, in
//! which order, and what is stopped when a launch fails or is interrupted.
//!
//! HOME is pointed at a temporary directory once for this whole test binary
//! (it is process-wide), so the broker's event log, usage store and image
//! store never touch the real ~/.qontain.

use qontain::runtime::broker_session::{self, BrokerSession};
use qontain::runtime::healthcheck;
use qontain::runtime::orchestrator::Orchestrator;
use qontain::runtime::testing::RecordingRuntime;
use qontain::spec::ComposeSpec;
use qontain::spec::agent::IsolationType;
use std::sync::Arc;

fn isolated_home() -> &'static std::path::Path {
    static HOME: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    HOME.get_or_init(|| {
        let home = tempfile::tempdir().unwrap().keep();
        unsafe {
            std::env::set_var("HOME", &home);
            std::env::remove_var("QONTAIN_MOCK_RUNTIME");
        }
        home
    })
}

fn orchestrator(runtime: &Arc<RecordingRuntime>) -> Orchestrator {
    isolated_home();
    Orchestrator::with_runtime(runtime.clone())
}

const CHAIN: &str = r#"
agents:
  c:
    image: c:latest
    depends_on: [b]
  b:
    image: b:latest
    depends_on: [a]
  a:
    image: a:latest
"#;

#[tokio::test]
async fn up_starts_agents_in_dependency_order() {
    let runtime = Arc::new(RecordingRuntime::default());
    let compose = ComposeSpec::parse(CHAIN).unwrap();
    orchestrator(&runtime).up(&compose, true).await.unwrap();
    assert_eq!(runtime.started(), ["a", "b", "c"]);
    assert!(runtime.stopped().is_empty());
}

#[tokio::test]
async fn a_failed_start_stops_the_agents_already_started_newest_first() {
    let runtime = Arc::new(RecordingRuntime::failing_on("c"));
    let compose = ComposeSpec::parse(CHAIN).unwrap();
    let err = orchestrator(&runtime).up(&compose, true).await.unwrap_err();
    assert!(
        format!("{err:#}").contains("cannot start agent c"),
        "{err:#}"
    );
    assert_eq!(runtime.started(), ["a", "b"]);
    assert_eq!(runtime.stopped(), ["id-b", "id-a"]);
}

#[tokio::test]
async fn a_stop_signal_during_startup_rolls_back() {
    let runtime = Arc::new(RecordingRuntime::hanging_on("c"));
    let compose = ComposeSpec::parse(CHAIN).unwrap();
    let stop = async {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        "SIGINT"
    };
    let err = orchestrator(&runtime)
        .launch_until(&compose, None, stop)
        .await
        .err()
        .expect("an interrupted launch is an error");
    assert!(err.to_string().contains("SIGINT"), "{err}");
    // The agent being started is stopped by name, then the started ones.
    assert_eq!(runtime.stopped(), ["c", "id-b", "id-a"]);
}

#[tokio::test]
async fn a_wire_to_an_agent_without_a_port_is_refused_before_anything_starts() {
    let runtime = Arc::new(RecordingRuntime::default());
    let compose = ComposeSpec::parse(
        r#"
agents:
  researcher:
    image: researcher:latest
  coder:
    image: coder:latest
wires:
  - from: researcher.findings
    to: coder
"#,
    )
    .unwrap();
    let err = orchestrator(&runtime).up(&compose, true).await.unwrap_err();
    assert!(err.to_string().contains("publishes no port"), "{err}");
    assert!(runtime.started().is_empty());
}

#[tokio::test]
async fn down_stops_in_reverse_dependency_order() {
    let runtime = Arc::new(RecordingRuntime::default());
    let compose = ComposeSpec::parse(CHAIN).unwrap();
    orchestrator(&runtime).down(&compose).await.unwrap();
    assert_eq!(runtime.stopped(), ["c", "b", "a"]);
}

#[tokio::test]
async fn the_mock_orchestrator_is_constructible() {
    isolated_home();
    assert!(Orchestrator::new().await.is_ok());
}

#[test]
fn compose_agent_spec_carries_service_config_through() {
    isolated_home();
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
    let spec = service.to_agent_spec("worker").unwrap();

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
fn compose_agent_spec_defaults_when_service_is_minimal() {
    isolated_home();
    let compose = ComposeSpec::parse("agents:\n  minimal:\n    image: minimal:latest\n").unwrap();
    let spec = compose.agents["minimal"].to_agent_spec("minimal").unwrap();
    // Empty entrypoint defers to the image's own CMD/ENTRYPOINT
    assert_eq!(spec.entrypoint, "");
    assert!(spec.budget.is_none());
    assert!(spec.healthcheck.is_none());
    assert!(spec.tools.is_empty());
}

#[test]
fn compose_build_never_reaches_the_orchestrator() {
    let err = ComposeSpec::parse("agents:\n  local:\n    build: ./my-agent\n")
        .unwrap_err()
        .to_string();
    assert!(err.contains("qontain build"), "{err}");
}

#[test]
fn compose_agent_spec_honours_compose_isolation() {
    isolated_home();
    let compose = ComposeSpec::parse(
        "agents:\n  sandboxed:\n    image: alpine:3.22\n    isolation: microvm\n  plain:\n    image: alpine:3.22\n",
    )
    .unwrap();
    let vm = compose.agents["sandboxed"]
        .to_agent_spec("sandboxed")
        .unwrap();
    assert_eq!(vm.runtime.isolation, IsolationType::MicroVM);
    let plain = compose.agents["plain"].to_agent_spec("plain").unwrap();
    assert_eq!(plain.runtime.isolation, IsolationType::Container);
}

#[tokio::test]
async fn wait_ready_returns_immediately_when_nothing_depends_on_agent() {
    let compose = ComposeSpec::parse(
        "agents:\n  loner:\n    image: loner:latest\n    ports: [\"18099:8080\"]\n",
    )
    .unwrap();
    // No healthcheck and nothing depends on it: no waiting at all,
    // even though nothing listens on the port.
    let deps = std::collections::HashSet::new();
    let started = std::time::Instant::now();
    healthcheck::wait_ready("loner", &compose.agents["loner"], &deps)
        .await
        .unwrap();
    assert!(started.elapsed() < std::time::Duration::from_millis(100));
}

#[tokio::test]
async fn wait_ready_gates_on_port_for_depended_upon_agent() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let compose = ComposeSpec::parse(&format!(
        "agents:\n  upstream:\n    image: u\n    ports: [\"{port}:8080\"]\n  downstream:\n    image: d\n    depends_on: [upstream]\n"
    ))
    .unwrap();
    let deps = std::collections::HashSet::from(["upstream"]);
    healthcheck::wait_ready("upstream", &compose.agents["upstream"], &deps)
        .await
        .unwrap();
    drop(listener);
}

#[tokio::test]
async fn wait_ready_uses_explicit_healthcheck_when_declared() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let app = axum::Router::new().route("/health", axum::routing::get(|| async { "ok" }));
        axum::serve(listener, app).await.unwrap();
    });
    let compose = ComposeSpec::parse(&format!(
        "agents:\n  checked:\n    image: c\n    healthcheck:\n      endpoint: http://127.0.0.1:{port}/health\n      interval_secs: 1\n      start_period_secs: 5\n"
    ))
    .unwrap();
    let deps = std::collections::HashSet::new();
    healthcheck::wait_ready("checked", &compose.agents["checked"], &deps)
        .await
        .unwrap();
    server.abort();
}

#[tokio::test]
async fn wait_ready_fails_when_healthcheck_never_passes() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let compose = ComposeSpec::parse(&format!(
        "agents:\n  sick:\n    image: s\n    healthcheck:\n      endpoint: http://127.0.0.1:{port}/health\n      interval_secs: 1\n      start_period_secs: 1\n"
    ))
    .unwrap();
    let deps = std::collections::HashSet::new();
    let result = healthcheck::wait_ready("sick", &compose.agents["sick"], &deps).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn the_broker_session_serves_and_records_under_home() {
    let home = isolated_home();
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

    let events_dir = home.join(".qontain").join("events");
    let before = std::fs::read_dir(&events_dir).map_or(0, |d| d.count());
    let session = BrokerSession::start(&compose, None).await.unwrap();
    let port = session.port();
    let resp = reqwest::get(format!("http://127.0.0.1:{port}/healthz"))
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(std::fs::read_dir(&events_dir).unwrap().count(), before + 1);

    // Dropping the session stops its listeners.
    drop(session);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(
        reqwest::get(format!("http://127.0.0.1:{port}/healthz"))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn a_refused_duplicate_compose_up_leaves_the_live_agents_usage_alone() {
    isolated_home();
    let dir = tempfile::tempdir().unwrap();
    let paths = qontain::runtime::RuntimePaths::new(dir.path());
    let me = std::process::id();
    qontain::state::StateStore::with_path(paths.state_file())
        .unwrap()
        .register_agent(qontain::state::AgentState {
            id: "live".into(),
            name: "worker".into(),
            pid: me,
            pid_start_time: qontain::runtime::process::ProcessIdentity::capture(me).start_time,
            isolation: "native".into(),
            ..Default::default()
        })
        .unwrap();
    let usage_file = dir.path().join("usage.json");
    let usage = qontain::state::usage::UsageStore::with_path(usage_file.clone()).unwrap();
    usage.record("worker", 100, 50, 0.25, 0, 0).unwrap();
    usage.record_tool_call("worker").unwrap();
    usage.record("first", 7, 0, 0.0, 0, 0).unwrap();
    usage.flush().unwrap();

    let runtime = Arc::new(qontain::runtime::ContainerRuntime::with_paths(paths).unwrap());
    let compose = ComposeSpec::parse(
        "agents:\n  worker:\n    image: alpine:3.22\n    isolation: container\n",
    )
    .unwrap();
    let err = Orchestrator::with_runtime(runtime)
        .resetting_usage_in(usage_file.clone())
        .up(&compose, true)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("already running"), "{err:#}");

    let worker = usage.get("worker").unwrap();
    assert_eq!(worker.total_tokens(), 150);
    assert_eq!(worker.tool_calls, 1);
    assert_eq!(usage.get("first").unwrap().prompt_tokens, 7);
}

#[test]
fn health_endpoint_paths_resolve_to_the_first_published_port() {
    use qontain::runtime::healthcheck::health_url;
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
    let broker = Arc::new(EgressBroker::new_insecure_for_tests(usage));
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
        ..Default::default()
    };
    let state = |ip: Option<&str>| AgentState {
        id: "id".into(),
        name: "solo".into(),
        image: "alpine".into(),
        isolation: "native".into(),
        container_ip: ip.map(String::from),
        ..Default::default()
    };
    let client = reqwest::Client::new();
    let url = format!("http://{addr}/egress/example.com/x");

    // No address known: nothing is registered, and the wait still ends
    // with the guard.
    let guard = broker.expect_registration();
    broker_session::register_agent_policy(&broker, Some(state(None)), policy())
        .await
        .unwrap();
    drop(guard);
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

    let guard = broker.expect_registration();
    broker_session::register_agent_policy(&broker, Some(state(Some("127.0.0.1"))), policy())
        .await
        .unwrap();
    drop(guard);
    let body = client
        .post(&url)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(body.contains("allowlist"), "{body}");

    // Another agent claiming the same address is refused, not silently
    // dropped: its requests would be billed to "solo".
    let other = AgentPolicy {
        agent_name: "other".into(),
        ..policy()
    };
    let err = broker_session::register_agent_policy(&broker, Some(state(Some("127.0.0.1"))), other)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("127.0.0.1"), "{err:#}");
}
