//! Compose runs against a recording runtime (`src/runtime/orchestrator.rs`):
//! what is started, with what, in which order, and what is stopped when a
//! launch fails or is interrupted. HOME points at a temporary directory for
//! this whole binary.

#[path = "common/runtime.rs"]
mod runtime_fixtures;
#[path = "common/stdio_mcp.rs"]
mod stdio_mcp;

use qontain::runtime::orchestrator::Orchestrator;
use qontain::runtime::testing::RecordingRuntime;
use qontain::spec::ComposeSpec;
use qontain::spec::agent::IsolationType;
use runtime_fixtures::{EnvVar, env_lock, isolated_home};
use std::sync::Arc;
use std::time::Duration;

const INTERRUPT_AFTER: Duration = Duration::from_millis(50);

fn orchestrator(runtime: &Arc<RecordingRuntime>) -> Orchestrator {
    isolated_home();
    Orchestrator::with_runtime(runtime.clone())
}

fn compose(yaml: &str) -> ComposeSpec {
    ComposeSpec::parse(yaml).unwrap()
}

const CHAIN: &str = "agents:\n  c:\n    image: c:latest\n    depends_on: [b]\n  b:\n    \
                     image: b:latest\n    depends_on: [a]\n  a:\n    image: a:latest\n";

#[tokio::test]
async fn up_starts_agents_in_dependency_order() {
    let _signals = env_lock().await;
    let runtime = Arc::new(RecordingRuntime::default());
    orchestrator(&runtime)
        .up(&compose(CHAIN), true)
        .await
        .unwrap();
    assert_eq!(runtime.started(), ["a", "b", "c"]);
    assert!(runtime.stopped().is_empty());
}

#[tokio::test]
async fn a_failed_start_stops_the_agents_already_started_newest_first() {
    let _signals = env_lock().await;
    let runtime = Arc::new(RecordingRuntime::failing_on("c"));
    let err = orchestrator(&runtime)
        .up(&compose(CHAIN), true)
        .await
        .unwrap_err();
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
    let stop = async {
        tokio::time::sleep(INTERRUPT_AFTER).await;
        "SIGINT"
    };
    let err = orchestrator(&runtime)
        .launch_until(&compose(CHAIN), None, stop)
        .await
        .err()
        .expect("an interrupted launch is an error");
    assert!(err.to_string().contains("SIGINT"), "{err}");
    // The agent being started is stopped by name, then the started ones.
    assert_eq!(runtime.stopped(), ["c", "id-b", "id-a"]);
}

#[tokio::test]
async fn a_wire_to_an_agent_without_a_port_is_refused_before_anything_starts() {
    let _signals = env_lock().await;
    let runtime = Arc::new(RecordingRuntime::default());
    let err = orchestrator(&runtime)
        .up(
            &compose(
                "agents:\n  researcher:\n    image: r\n  coder:\n    image: c\nwires:\n  \
                 - from: researcher.findings\n    to: coder\n",
            ),
            true,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("publishes no port"), "{err}");
    assert!(runtime.started().is_empty());
}

#[tokio::test]
async fn an_agent_the_host_cannot_run_is_refused_before_anything_starts() {
    let _signals = env_lock().await;
    let runtime = Arc::new(RecordingRuntime::default());
    let mut compose = compose(CHAIN);
    let wasm: ComposeSpec = serde_yaml::from_str("agents:\n  a:\n    image: a\n").unwrap();
    compose.agents.insert("a".into(), wasm.agents["a"].clone());
    let mut service = compose.agents["c"].clone();
    service.isolation = Some(IsolationType::Wasm);
    compose.agents.insert("c".into(), service);
    let err = orchestrator(&runtime).up(&compose, true).await.unwrap_err();
    assert!(format!("{err:#}").contains("wasm"), "{err:#}");
    assert!(runtime.started().is_empty(), "{:?}", runtime.started());
}

#[tokio::test]
async fn down_stops_in_reverse_dependency_order() {
    let runtime = Arc::new(RecordingRuntime::default());
    orchestrator(&runtime).down(&compose(CHAIN)).await.unwrap();
    assert_eq!(runtime.stopped(), ["c", "b", "a"]);
}

#[tokio::test]
async fn status_lists_every_agent_of_the_topology() {
    let runtime = Arc::new(RecordingRuntime::default());
    orchestrator(&runtime)
        .status(&compose(CHAIN))
        .await
        .unwrap();
    assert!(runtime.events().is_empty(), "status only reads");
}

#[tokio::test]
async fn the_runtime_is_given_each_services_config() {
    isolated_home();
    let _env = env_lock().await;
    // A microVM is refused here before anything starts unless allowed.
    let _downgrade = EnvVar::set("QONTAIN_ALLOW_ISOLATION_DOWNGRADE", Some("1"));
    let runtime = Arc::new(RecordingRuntime::default());
    let compose = compose(
        "agents:\n  worker:\n    image: worker:v2\n    ports: [\"9000:8080\"]\n    \
         tools: [web-search, terminal]\n    volumes: [\"./data:/data\"]\n    entrypoint: /start.sh\n    \
         env: {MODE: fast}\n    isolation: microvm\n    budget:\n      max_tokens: 1000\n    \
         healthcheck:\n      endpoint: http://localhost:9000/health\n      interval_secs: 2\n      \
         start_period_secs: 20\n  minimal:\n    image: minimal:latest\n",
    );
    orchestrator(&runtime).up(&compose, true).await.unwrap();
    let starts = runtime.starts();
    let (spec, config) = starts.iter().find(|(s, _)| s.name == "worker").unwrap();
    assert_eq!(config.name, "worker");
    assert_eq!(config.ports, ["9000:8080"]);
    assert_eq!(config.env, ["MODE=fast"]);
    assert!(config.broker.is_none(), "an offline run has no broker");
    assert!(config.reset_usage.is_none());
    assert_eq!(spec.runtime.base, "worker:v2");
    assert_eq!(spec.runtime.isolation, IsolationType::MicroVM);
    assert_eq!(spec.tools, ["web-search", "terminal"]);
    assert_eq!(spec.volumes, ["./data:/data"]);
    assert_eq!(spec.entrypoint, "/start.sh");
    assert_eq!(spec.budget.as_ref().unwrap().max_tokens, Some(1000));
    let hc = spec.healthcheck.as_ref().unwrap();
    assert_eq!((hc.interval_secs, hc.start_period_secs), (2, 20));

    let (spec, _) = starts.iter().find(|(s, _)| s.name == "minimal").unwrap();
    assert_eq!(spec.entrypoint, "", "the image's own command runs");
    assert!(spec.budget.is_none() && spec.healthcheck.is_none() && spec.tools.is_empty());
    assert_eq!(spec.runtime.isolation, IsolationType::Container);
}

#[tokio::test]
async fn a_brokered_run_points_its_agents_at_one_broker_and_hands_out_wire_keys() {
    isolated_home();
    let _env = env_lock().await;
    let _token = EnvVar::set("QONTAIN_BROKER_TOKEN", None);
    let _bind = EnvVar::set("QONTAIN_BROKER_BIND", None);
    let runtime = Arc::new(RecordingRuntime::default());
    let usage = tempfile::tempdir().unwrap();
    let usage_file = usage.path().join("usage.json");
    let compose = compose(
        "agents:\n  sender:\n    image: s\n    budget: {max_tokens: 10}\n  \
         receiver:\n    image: r\n    ports: [\"18401:8080\"]\nwires:\n  - from: sender.out\n    to: receiver\n",
    );
    let launched = Orchestrator::with_runtime(runtime.clone())
        .with_broker()
        .resetting_usage_in(usage_file.clone())
        .launch_until(&compose, None, std::future::pending())
        .await
        .unwrap();
    let port = launched.broker_port().expect("a broker serves the run");
    assert!(launched.is_monitored(), "the sender's budget is enforced");
    let starts = runtime.starts();
    assert_eq!(starts.len(), 2);
    for (_, config) in &starts {
        assert_eq!(config.broker.as_ref().unwrap().port, port);
        assert_eq!(config.reset_usage.as_deref(), Some(usage_file.as_path()));
    }
    let env_of = |name: &str| {
        starts
            .iter()
            .find(|(_, c)| c.name == name)
            .unwrap()
            .1
            .env
            .clone()
    };
    assert!(
        env_of("receiver")
            .iter()
            .any(|e| e.starts_with("QONTAIN_WIRE_KEY=")),
        "the destination verifies deliveries"
    );
    assert!(
        !env_of("sender")
            .iter()
            .any(|e| e.starts_with("QONTAIN_WIRE_KEY=")),
        "only the destination may hold its key"
    );
    drop(launched);
}

#[tokio::test]
async fn a_replayed_run_keeps_the_recorded_usage() {
    isolated_home();
    let _env = env_lock().await;
    let runtime = Arc::new(RecordingRuntime::default());
    let usage = tempfile::tempdir().unwrap();
    let replay = qontain::network::broker::ReplayCache::from_events(
        &[],
        qontain::network::broker::ReplayMode::Strict,
    );
    let launched = Orchestrator::with_runtime(runtime.clone())
        .with_broker()
        .resetting_usage_in(usage.path().join("usage.json"))
        .launch_until(
            &compose("agents:\n  a:\n    image: a\n"),
            Some(replay),
            std::future::pending(),
        )
        .await
        .unwrap();
    assert!(!launched.is_monitored());
    assert!(runtime.starts()[0].1.reset_usage.is_none());
}

#[tokio::test]
async fn a_refused_duplicate_compose_up_leaves_the_live_agents_usage_alone() {
    let _signals = env_lock().await;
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
    let err = Orchestrator::with_runtime(runtime)
        .resetting_usage_in(usage_file)
        .up(
            &compose("agents:\n  worker:\n    image: alpine:3.22\n    isolation: container\n"),
            true,
        )
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("already running"), "{err:#}");

    let worker = usage.get("worker").unwrap();
    assert_eq!(worker.total_tokens(), 150);
    assert_eq!(worker.tool_calls, 1);
    assert_eq!(usage.get("first").unwrap().prompt_tokens, 7);
}

#[tokio::test]
async fn the_mock_orchestrator_is_constructible() {
    isolated_home();
    let _env = env_lock().await;
    let _mock = EnvVar::set("QONTAIN_MOCK_RUNTIME", Some("1"));
    assert!(Orchestrator::new().await.is_ok());
}

/// Wait until `runtime` has started `count` agents.
async fn started(runtime: &RecordingRuntime, count: usize) {
    let deadline = tokio::time::Instant::now() + runtime_fixtures::DEADLINE;
    while runtime.started().len() < count {
        assert!(
            tokio::time::Instant::now() < deadline,
            "{:?}",
            runtime.started()
        );
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn a_foreground_run_stops_every_agent_newest_first_on_a_stop_signal() {
    let _signals = env_lock().await;
    let runtime = Arc::new(RecordingRuntime::default());
    let orchestrator = orchestrator(&runtime);
    let up = tokio::spawn(async move { orchestrator.up(&compose(CHAIN), false).await });
    started(&runtime, 3).await;
    assert!(runtime.stopped().is_empty(), "stopped before the signal");
    // The run's handlers are installed before it starts anything.
    nix::sys::signal::raise(nix::sys::signal::Signal::SIGINT).unwrap();
    tokio::time::timeout(runtime_fixtures::DEADLINE, up)
        .await
        .expect("the run did not stop")
        .unwrap()
        .unwrap();
    assert_eq!(runtime.stopped(), ["c", "b", "a"]);
}

#[tokio::test]
async fn a_supervisor_stops_its_agents_and_its_record_once_they_have_exited() {
    let home = isolated_home();
    let _signals = env_lock().await;
    let runtime = Arc::new(RecordingRuntime::default());
    let compose_file = home.join("supervised.yaml");
    std::fs::write(&compose_file, CHAIN).unwrap();
    let compose_file = compose_file.display().to_string();
    // The recording runtime reports no agent running: the first check ends
    // the supervision.
    orchestrator(&runtime)
        .supervise(
            &compose(CHAIN),
            &compose_file,
            None,
            qontain::network::broker::ReplayMode::Loose,
        )
        .await
        .unwrap();
    assert_eq!(runtime.started(), ["a", "b", "c"]);
    assert_eq!(runtime.stopped(), ["c", "b", "a"]);
    assert!(
        qontain::state::supervisor::read(std::path::Path::new(&compose_file))
            .unwrap()
            .is_none(),
        "the supervisor's record was left behind"
    );
}

#[tokio::test]
async fn a_replay_runs_the_topology_against_a_recorded_run() {
    isolated_home();
    let _signals = env_lock().await;
    let run_id = format!("run-replay{}", std::process::id());
    drop(qontain::state::events::EventLog::create(&run_id).unwrap());
    let runtime = Arc::new(RecordingRuntime::default());
    for mode in [
        qontain::network::broker::ReplayMode::Strict,
        qontain::network::broker::ReplayMode::Loose,
    ] {
        orchestrator(&runtime)
            .replay(&compose(CHAIN), &run_id, mode, true)
            .await
            .unwrap();
    }
    assert_eq!(runtime.started(), ["a", "b", "c", "a", "b", "c"]);

    let supervised = Arc::new(RecordingRuntime::default());
    orchestrator(&supervised)
        .supervise(
            &compose(CHAIN),
            &isolated_home().join("replayed.yaml").display().to_string(),
            Some(&run_id),
            qontain::network::broker::ReplayMode::Loose,
        )
        .await
        .unwrap();
    assert_eq!(supervised.stopped(), ["c", "b", "a"]);
}

#[tokio::test]
async fn a_replay_of_a_run_that_was_never_recorded_fails() {
    isolated_home();
    let runtime = Arc::new(RecordingRuntime::default());
    let err = orchestrator(&runtime)
        .replay(
            &compose(CHAIN),
            "run-neverwas",
            qontain::network::broker::ReplayMode::Strict,
            true,
        )
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("run-neverwas"), "{err:#}");
    assert!(runtime.started().is_empty());
}

/// A topology whose agent `researcher` has the fake stdio server `files`.
fn stdio_compose() -> ComposeSpec {
    let args = stdio_mcp::args()
        .iter()
        .map(|a| format!("\"{a}\""))
        .collect::<Vec<_>>()
        .join(", ");
    compose(&format!(
        "agents:\n  researcher:\n    image: r\n    mcp:\n      files:\n        command: {}\n        \
         args: [{args}]\n        tools: [search]\n",
        stdio_mcp::COMMAND
    ))
}

#[tokio::test]
async fn compose_up_starts_an_agents_stdio_server_before_it_and_stops_it_with_the_run() {
    isolated_home();
    let _env = env_lock().await;
    let _token = EnvVar::set("QONTAIN_BROKER_TOKEN", None);
    let _bind = EnvVar::set("QONTAIN_BROKER_BIND", None);
    let runtime = Arc::new(RecordingRuntime::default());
    let dir = tempfile::tempdir().unwrap();
    let launcher = stdio_mcp::PlainLauncher::new(dir.path());

    let launched = Orchestrator::with_runtime(runtime.clone())
        .with_broker()
        .with_mcp_launcher(launcher.clone())
        .launch_until(&stdio_compose(), None, std::future::pending())
        .await
        .unwrap();

    let process = launcher.process_of("researcher.mcp.files");
    assert!(!process.has_exited());
    assert_eq!(runtime.started(), ["researcher"]);
    let (_, config) = &runtime.starts()[0];
    let port = launched.broker_port().unwrap();
    assert!(
        config.env.iter().all(|e| !e.starts_with("FAKE_MCP")),
        "the server's variables are not the agent's: {:?}",
        config.env
    );
    assert_eq!(config.broker.as_ref().unwrap().port, port);

    launched.stop_mcp_servers().await;

    assert_eq!(process.exited_status(), Some(0));
}

#[tokio::test]
async fn an_agent_that_fails_to_start_takes_its_stdio_servers_down_with_it() {
    isolated_home();
    let _env = env_lock().await;
    let _token = EnvVar::set("QONTAIN_BROKER_TOKEN", None);
    let _bind = EnvVar::set("QONTAIN_BROKER_BIND", None);
    let runtime = Arc::new(RecordingRuntime::failing_on("researcher"));
    let dir = tempfile::tempdir().unwrap();
    let launcher = stdio_mcp::PlainLauncher::new(dir.path());

    let err = Orchestrator::with_runtime(runtime)
        .with_broker()
        .with_mcp_launcher(launcher.clone())
        .launch_until(&stdio_compose(), None, std::future::pending())
        .await
        .err()
        .unwrap();

    assert!(
        format!("{err:#}").contains("cannot start agent researcher"),
        "{err:#}"
    );
    let process = launcher.process_of("researcher.mcp.files");
    assert_eq!(process.exited_status(), Some(0));
}
