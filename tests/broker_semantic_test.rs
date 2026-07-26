//! Phase 3 broker tests: channels (wires), tool brokering, flight recorder,
//! and replay mode.

use qontain::network::broker::{AgentPolicy, EgressBroker, ReplayCache, Wire};
use qontain::spec::{Budget, BudgetAction};
use qontain::state::events::{EventLog, kind};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;
use std::sync::Arc;

fn loopback_policy(name: &str, budget: Option<Budget>, tools: Vec<String>) -> AgentPolicy {
    AgentPolicy {
        agent_name: name.into(),
        source_ips: vec!["127.0.0.1".into()],
        allowed_hosts: vec![],
        budget,
        tools_allowed: tools,
    }
}

async fn serve(broker: EgressBroker) -> SocketAddr {
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });
    addr
}

/// A destination "agent" that accepts channel messages and echoes back.
async fn mock_channel_receiver() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = axum::Router::new().route(
        "/channels/{channel}",
        axum::routing::post(
            |axum::extract::Path(channel): axum::extract::Path<String>, body: String| async move {
                format!("received on {}: {}", channel, body)
            },
        ),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

#[tokio::test]
async fn channel_message_routes_along_declared_wire() {
    let dir = tempfile::tempdir().unwrap();
    let receiver = mock_channel_receiver().await;

    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage);
    broker
        .register(loopback_policy("researcher", None, vec![]))
        .await;
    broker
        .add_wire(Wire {
            from_agent: "researcher".into(),
            channel: "findings".into(),
            to_agent: "coder".into(),
            to_addr: receiver.to_string(),
            schema: None,
        })
        .await;
    let addr = serve(broker).await;

    let resp = reqwest::Client::new()
        .post(format!("http://{}/channels/findings", addr))
        .body("market analysis complete")
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    assert!(body.contains("received on findings"));
    assert!(body.contains("market analysis complete"));
}

#[tokio::test]
async fn channel_message_denied_without_wire() {
    let dir = tempfile::tempdir().unwrap();
    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage);
    broker
        .register(loopback_policy("researcher", None, vec![]))
        .await;
    // No wires declared at all
    let addr = serve(broker).await;

    let resp = reqwest::Client::new()
        .post(format!("http://{}/channels/exfiltrate", addr))
        .body("secrets")
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 403);
    assert!(resp.text().await.unwrap().contains("no declared wire"));
}

#[tokio::test]
async fn channel_denied_for_unregistered_source() {
    let dir = tempfile::tempdir().unwrap();
    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage);
    let addr = serve(broker).await;

    let resp = reqwest::Client::new()
        .post(format!("http://{}/channels/findings", addr))
        .body("x")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
}

/// A mock host-side tool backend.
async fn mock_tool_backend() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = axum::Router::new().route(
        "/",
        axum::routing::post(|body: String| async move { format!("tool-result: {}", body) }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

#[tokio::test]
async fn tool_call_dispatches_to_registered_backend() {
    let dir = tempfile::tempdir().unwrap();
    let backend = mock_tool_backend().await;
    // SAFETY: test-only env mutation; tool name unique to this test
    unsafe {
        std::env::set_var("QONTAIN_TOOL_SEARCH_ALPHA", format!("http://{}/", backend));
    }

    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage);
    broker
        .register(loopback_policy("worker", None, vec!["search-alpha".into()]))
        .await;
    let addr = serve(broker).await;

    let resp = reqwest::Client::new()
        .post(format!("http://{}/tools/search-alpha", addr))
        .body("query: rust containers")
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    assert!(resp.text().await.unwrap().contains("tool-result"));
}

#[tokio::test]
async fn tool_call_denied_when_not_in_tools_allowed() {
    let dir = tempfile::tempdir().unwrap();
    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage);
    broker
        .register(loopback_policy("worker", None, vec!["web-search".into()]))
        .await;
    let addr = serve(broker).await;

    let resp = reqwest::Client::new()
        .post(format!("http://{}/tools/terminal", addr))
        .body("rm -rf /")
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 403);
    assert!(resp.text().await.unwrap().contains("tools_allowed"));
}

#[tokio::test]
async fn tool_call_denied_once_max_tool_calls_reached() {
    let dir = tempfile::tempdir().unwrap();
    let backend = mock_tool_backend().await;
    unsafe {
        std::env::set_var("QONTAIN_TOOL_SEARCH_BETA", format!("http://{}/", backend));
    }

    let usage_path = dir.path().join("usage.json");
    let usage = UsageStore::with_path(usage_path.clone()).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage);

    let budget = Budget {
        max_tokens: None,
        max_cost_usd: None,
        max_duration_secs: None,
        max_tool_calls: Some(2),
        on_exceed: BudgetAction::Stop,
    };
    broker
        .register(loopback_policy(
            "worker",
            Some(budget),
            vec!["search-beta".into()],
        ))
        .await;
    let addr = serve(broker).await;

    let client = reqwest::Client::new();
    let url = format!("http://{}/tools/search-beta", addr);

    assert_eq!(
        client.post(&url).body("1").send().await.unwrap().status(),
        200
    );
    assert_eq!(
        client.post(&url).body("2").send().await.unwrap().status(),
        200
    );
    // Third call: 2 >= max_tool_calls(2) -> denied
    let r3 = client.post(&url).body("3").send().await.unwrap();
    assert_eq!(r3.status(), 429);
    assert!(r3.text().await.unwrap().contains("max_tool_calls"));

    let usage = UsageStore::with_path(usage_path)
        .unwrap()
        .get("worker")
        .unwrap();
    assert_eq!(usage.tool_calls, 2);
}

#[tokio::test]
async fn tool_call_without_backend_returns_501() {
    let dir = tempfile::tempdir().unwrap();
    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage);
    broker
        .register(loopback_policy("worker", None, vec!["ghost-tool".into()]))
        .await;
    let addr = serve(broker).await;

    let resp = reqwest::Client::new()
        .post(format!("http://{}/tools/ghost-tool", addr))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 501);
}

/// Mock LLM upstream for the recorder/replay tests.
async fn mock_llm_upstream(reply: &'static str) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = axum::Router::new().route(
        "/v1/messages",
        axum::routing::post(move || async move {
            (
                axum::http::StatusCode::OK,
                [("content-type", "application/json")],
                reply,
            )
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

#[tokio::test]
async fn flight_recorder_captures_egress_and_replay_serves_it() {
    let dir = tempfile::tempdir().unwrap();
    let events_path = dir.path().join("run-rec.jsonl");
    let upstream = mock_llm_upstream(
        r#"{"model":"claude-sonnet-4-5","content":[{"type":"text","text":"recorded answer"}],"usage":{"input_tokens":10,"output_tokens":5}}"#,
    )
    .await;

    // --- Recording run ---
    let usage = UsageStore::with_path(dir.path().join("usage1.json")).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage);
    let log = Arc::new(EventLog::create_at("run-rec", events_path.clone()).unwrap());
    broker.attach_event_log(log).await;
    broker
        .register(AgentPolicy {
            agent_name: "researcher".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec![format!("127.0.0.1:{}", upstream.port())],
            budget: None,
            tools_allowed: vec![],
        })
        .await;
    let addr = serve(broker).await;

    let client = reqwest::Client::new();
    let live = client
        .post(format!(
            "http://{}/egress/127.0.0.1:{}/v1/messages",
            addr,
            upstream.port()
        ))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(live.status(), 200);

    // The event log captured the exchange, including the response body
    let events = EventLog::read_at(&events_path).unwrap();
    let egress: Vec<_> = events.iter().filter(|e| e.kind == kind::EGRESS).collect();
    assert_eq!(egress.len(), 1);
    assert!(
        egress[0]
            .detail
            .get("response_body")
            .and_then(|v| v.as_str())
            .unwrap()
            .contains("recorded answer")
    );

    // --- Replay run: upstream is gone, responses come from the recording ---
    let usage2 = UsageStore::with_path(dir.path().join("usage2.json")).unwrap();
    let replay_broker = EgressBroker::new_insecure_for_tests(usage2);
    replay_broker
        .register(AgentPolicy {
            agent_name: "researcher".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec!["anywhere.example.com".into()],
            budget: None,
            tools_allowed: vec![],
        })
        .await;
    replay_broker
        .enable_replay(ReplayCache::from_events(&events))
        .await;
    let replay_addr = serve(replay_broker).await;

    let replayed = client
        .post(format!(
            "http://{}/egress/anywhere.example.com/v1/messages",
            replay_addr
        ))
        .body("{}")
        .send()
        .await
        .unwrap();

    assert_eq!(replayed.status(), 200);
    assert_eq!(replayed.headers().get("x-qontain-replay").unwrap(), "1");
    assert!(replayed.text().await.unwrap().contains("recorded answer"));

    // Cache exhausted -> 410, still no upstream contact
    let exhausted = client
        .post(format!(
            "http://{}/egress/anywhere.example.com/v1/messages",
            replay_addr
        ))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(exhausted.status(), 410);
}

#[tokio::test]
async fn flight_recorder_captures_denials() {
    let dir = tempfile::tempdir().unwrap();
    let events_path = dir.path().join("run-den.jsonl");

    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage);
    let log = Arc::new(EventLog::create_at("run-den", events_path.clone()).unwrap());
    broker.attach_event_log(log).await;
    broker
        .register(loopback_policy("rogue", None, vec![]))
        .await;
    let addr = serve(broker).await;

    let resp = reqwest::Client::new()
        .post(format!("http://{}/egress/evil.example.com/x", addr))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);

    let events = EventLog::read_at(&events_path).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, kind::EGRESS_DENIED);
    assert_eq!(events[0].agent, "rogue");
    assert_eq!(
        events[0].detail.get("reason").and_then(|v| v.as_str()),
        Some("not_in_allowlist")
    );
}

#[tokio::test]
async fn schema_wire_delivers_conforming_and_rejects_nonconforming() {
    let dir = tempfile::tempdir().unwrap();
    let receiver = mock_channel_receiver().await;

    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage);
    broker
        .register(loopback_policy("researcher", None, vec![]))
        .await;
    broker
        .add_wire(Wire {
            from_agent: "researcher".into(),
            channel: "findings".into(),
            to_agent: "coder".into(),
            to_addr: receiver.to_string(),
            schema: Some(serde_json::json!({
                "type": "object",
                "required": ["topic", "confidence"],
                "properties": {
                    "topic": {"type": "string"},
                    "confidence": {"type": "number"}
                }
            })),
        })
        .await;
    let addr = serve(broker).await;
    let client = reqwest::Client::new();
    let url = format!("http://{}/channels/findings", addr);

    // Conforming payload -> delivered
    let ok = client
        .post(&url)
        .body(r#"{"topic":"markets","confidence":0.9}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
    assert!(ok.text().await.unwrap().contains("received on findings"));

    // Missing required field -> 422 with the violation named
    let bad = client
        .post(&url)
        .body(r#"{"topic":"markets"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 422);
    let body = bad.text().await.unwrap();
    assert!(body.contains("confidence"), "body: {body}");

    // Wrong type -> 422
    let wrong_type = client
        .post(&url)
        .body(r#"{"topic":"markets","confidence":"high"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_type.status(), 422);

    // Not JSON at all -> 422
    let not_json = client.post(&url).body("plain text").send().await.unwrap();
    assert_eq!(not_json.status(), 422);
    assert!(not_json.text().await.unwrap().contains("not valid JSON"));
}

#[tokio::test]
async fn schema_rejections_are_recorded_in_flight_recorder() {
    let dir = tempfile::tempdir().unwrap();
    let events_path = dir.path().join("run-schema.jsonl");
    let receiver = mock_channel_receiver().await;

    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage);
    let log = Arc::new(EventLog::create_at("run-schema", events_path.clone()).unwrap());
    broker.attach_event_log(log).await;
    broker
        .register(loopback_policy("researcher", None, vec![]))
        .await;
    broker
        .add_wire(Wire {
            from_agent: "researcher".into(),
            channel: "findings".into(),
            to_agent: "coder".into(),
            to_addr: receiver.to_string(),
            schema: Some(serde_json::json!({"type": "object", "required": ["topic"]})),
        })
        .await;
    let addr = serve(broker).await;

    let resp = reqwest::Client::new()
        .post(format!("http://{}/channels/findings", addr))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 422);

    let events = EventLog::read_at(&events_path).unwrap();
    let rejected: Vec<_> = events
        .iter()
        .filter(|e| e.detail.get("outcome").and_then(|v| v.as_str()) == Some("rejected_schema"))
        .collect();
    assert_eq!(rejected.len(), 1);
    assert!(
        rejected[0]
            .detail
            .get("violations")
            .and_then(|v| v.as_array())
            .is_some_and(|v| !v.is_empty())
    );
}
