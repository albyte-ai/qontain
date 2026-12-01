use super::*;
use std::time::Duration;

fn spec() -> AgentSpec {
    AgentSpec::parse(
        "name: a\nversion: \"1\"\nruntime: {base: busybox}\nmodel: none\nentrypoint: a\n",
    )
    .unwrap()
}

fn config(name: &str) -> StartConfig {
    StartConfig {
        name: name.into(),
        ports: vec!["8080:80".into()],
        env: vec!["A=1".into()],
        network: None,
        broker: None,
        reset_usage: None,
    }
}

fn instance(name: &str) -> AgentInstance {
    AgentInstance {
        id: format!("id-{name}"),
        name: name.into(),
        image: "img".into(),
        status: "running".into(),
        ports: vec![],
        started_at: String::new(),
    }
}

#[tokio::test]
async fn the_mock_runtime_gives_canned_answers_and_starts_nothing() {
    let mock = MockRuntime {
        agents: vec![instance("a")],
        inspect_result: None,
    };
    let first = mock.start_agent(&spec(), &config("a")).await.unwrap();
    assert_ne!(
        mock.start_agent(&spec(), &config("a")).await.unwrap(),
        first
    );
    assert_eq!(mock.list_agents(true).await.unwrap()[0].name, "a");
    assert!(mock.inspect("a").await.is_err());
    mock.stop_agent("a", true, 0).await.unwrap();
    mock.attach("a").await.unwrap();

    let info = AgentInspectInfo {
        id: "id".into(),
        name: "a".into(),
        image: "img".into(),
        status: "running".into(),
        started_at: String::new(),
        ports: vec![],
        budget: None,
        grants: None,
    };
    let mock = MockRuntime {
        agents: vec![],
        inspect_result: Some(info),
    };
    assert_eq!(mock.inspect("a").await.unwrap().id, "id");
}

#[tokio::test]
async fn the_recording_runtime_records_starts_and_stops_in_order() {
    let runtime = RecordingRuntime::default();
    assert_eq!(
        runtime.start_agent(&spec(), &config("a")).await.unwrap(),
        "id-a"
    );
    runtime.stop_agent("id-a", false, 3).await.unwrap();
    assert_eq!(
        runtime.events(),
        [
            RuntimeEvent::Started("a".into()),
            RuntimeEvent::Stopped("id-a".into())
        ]
    );
    assert_eq!(runtime.started(), ["a"]);
    assert_eq!(runtime.stopped(), ["id-a"]);
    let starts = runtime.starts();
    assert_eq!(starts.len(), 1);
    assert_eq!(starts[0].1.env, ["A=1"]);
    assert!(runtime.list_agents(true).await.unwrap().is_empty());
    assert!(runtime.inspect("a").await.is_err());
    runtime.attach("a").await.unwrap();
}

#[tokio::test]
async fn the_recording_runtime_fails_or_hangs_on_the_named_agent() {
    let failing = RecordingRuntime::failing_on("b");
    let err = failing
        .start_agent(&spec(), &config("b"))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("injected start failure for b"),
        "{err}"
    );
    assert!(failing.started().is_empty());
    failing.start_agent(&spec(), &config("a")).await.unwrap();

    let hanging = RecordingRuntime::hanging_on("b");
    let (spec, config) = (spec(), config("b"));
    let start = hanging.start_agent(&spec, &config);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), start)
            .await
            .is_err()
    );
    assert!(hanging.started().is_empty());
}
