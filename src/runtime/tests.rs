use super::*;
use crate::runtime::testing::{RecordingRuntime, RuntimeEvent};
use std::sync::Arc;

#[tokio::test]
async fn a_runtime_without_records_cannot_report_pause_or_resume() {
    let runtime = RecordingRuntime::default();
    assert!(runtime.agent_state("a").unwrap().is_none());
    assert!(!runtime.is_agent_running("a").await.unwrap());
    for err in [
        runtime.container_logs("a", 10).await.unwrap_err(),
        runtime.pause_agent("a").await.unwrap_err(),
        runtime.resume_agent("a").await.unwrap_err(),
    ] {
        assert!(
            err.to_string().contains("agent a") || err.to_string().contains("for a"),
            "{err}"
        );
    }
}

#[tokio::test]
async fn budget_enforcement_through_a_runtime_force_stops() {
    let runtime = Arc::new(RecordingRuntime::default());
    let control = RuntimeControl(runtime.clone());
    assert!(!control.is_running("a").await.unwrap());
    assert!(control.pause("a").await.is_err());
    control.stop("a").await.unwrap();
    assert_eq!(runtime.events(), [RuntimeEvent::Stopped("a".into())]);
}

#[tokio::test]
async fn a_container_runtime_controls_its_own_agents() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = ContainerRuntime::with_paths(RuntimePaths::new(dir.path())).unwrap();
    assert!(!AgentControl::is_running(&runtime, "ghost").await.unwrap());
    assert!(AgentControl::pause(&runtime, "ghost").await.is_err());
    assert!(AgentControl::stop(&runtime, "ghost").await.is_err());
}

#[tokio::test]
async fn a_dropped_listener_handle_stops_its_task() {
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let task = AbortOnDrop(tokio::spawn(async move {
        let _keep = tx;
        std::future::pending::<()>().await;
    }));
    drop(task);
    assert!(rx.await.is_err(), "the task's state was dropped");
}

#[test]
fn the_clock_reads_seconds_since_the_epoch() {
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let now = now_secs();
    assert!(now >= before && now <= before + 1, "{before} {now}");
}

#[test]
fn a_broker_handle_never_prints_its_token() {
    let dir = tempfile::tempdir().unwrap();
    let usage = crate::state::usage::UsageStore::with_path(dir.path().join("u.json")).unwrap();
    let handle = BrokerHandle {
        broker: Arc::new(crate::network::broker::EgressBroker::new_insecure_for_tests(usage)),
        port: 9118,
        token: Some("s3cret".into()),
    };
    let printed = format!("{handle:?}");
    assert!(printed.contains("9118"), "{printed}");
    assert!(!printed.contains("s3cret"), "{printed}");
}

#[test]
fn preflight_refuses_an_isolation_no_backend_runs() {
    let mut spec = AgentSpec::parse(
        "name: a\nversion: \"1\"\nruntime: {base: busybox, isolation: container}\nmodel: none\n\
         entrypoint: a\n",
    )
    .unwrap();
    spec.runtime.isolation = crate::spec::agent::IsolationType::Wasm;
    assert!(preflight(&spec).is_err());
}
