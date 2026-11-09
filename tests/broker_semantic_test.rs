//! Phase 3 broker tests: channels (wires), tool brokering, flight recorder,
//! and replay mode.

use qontain::network::broker::{AgentPolicy, EgressBroker, ReplayCache, ReplayMode, Wire, WireKey};
use qontain::spec::{Budget, BudgetAction};
use qontain::state::events::{EventKind, EventLog, Outcome};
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
        ..Default::default()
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
        .try_register(loopback_policy("researcher", None, vec![]))
        .await
        .unwrap();
    broker
        .try_add_wire(Wire {
            from_agent: "researcher".into(),
            channel: "findings".into(),
            to_agent: "coder".into(),
            to_addr: receiver.to_string(),
            key: WireKey::generate().unwrap(),
            schema: None,
        })
        .await
        .unwrap();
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
        .try_register(loopback_policy("researcher", None, vec![]))
        .await
        .unwrap();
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
        axum::routing::post(|headers: axum::http::HeaderMap, body: String| async move {
            let content_type = headers
                .get("content-type")
                .map(|v| v.to_str().unwrap().to_string())
                .unwrap_or_default();
            (
                [("content-type", "application/x-tool-result")],
                format!("tool-result ({content_type}): {body}"),
            )
        }),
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

    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage)
        .with_tool_endpoint("search-alpha", &format!("http://{backend}/"));
    broker
        .try_register(loopback_policy("worker", None, vec!["search-alpha".into()]))
        .await
        .unwrap();
    let addr = serve(broker).await;

    let resp = reqwest::Client::new()
        .post(format!("http://{}/tools/search-alpha", addr))
        .header("content-type", "application/json")
        .body(r#"{"query":"rust containers"}"#)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    // Content types cross the broker in both directions.
    assert_eq!(resp.headers()["content-type"], "application/x-tool-result");
    let body = resp.text().await.unwrap();
    assert!(body.contains("tool-result (application/json)"), "{body}");
}

#[tokio::test]
async fn tool_call_denied_when_not_in_tools_allowed() {
    let dir = tempfile::tempdir().unwrap();
    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage);
    broker
        .try_register(loopback_policy("worker", None, vec!["web-search".into()]))
        .await
        .unwrap();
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

    let usage_path = dir.path().join("usage.json");
    let usage = UsageStore::with_path(usage_path.clone()).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage)
        .with_tool_endpoint("search-beta", &format!("http://{backend}/"));

    let budget = Budget {
        max_tokens: None,
        max_cost_usd: None,
        max_duration_secs: None,
        max_tool_calls: Some(2),
        max_concurrent_requests: None,
        on_exceed: BudgetAction::Stop,
        ..Default::default()
    };
    broker
        .try_register(loopback_policy(
            "worker",
            Some(budget),
            vec!["search-beta".into()],
        ))
        .await
        .unwrap();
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
        .try_register(loopback_policy("worker", None, vec!["ghost-tool".into()]))
        .await
        .unwrap();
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
        .try_register(AgentPolicy {
            agent_name: "researcher".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec![format!("127.0.0.1:{}", upstream.port())],
            budget: None,
            tools_allowed: vec![],
            ..Default::default()
        })
        .await
        .unwrap();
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
    let _ = live.text().await.unwrap();

    // The event log captured the exchange, including the response body
    let events = EventLog::read_at(&events_path).unwrap();
    let egress: Vec<_> = events
        .iter()
        .filter(|e| e.kind == EventKind::Egress)
        .collect();
    assert_eq!(egress.len(), 1);
    assert!(
        egress[0]
            .detail
            .get("response_body")
            .and_then(|v| v.as_str())
            .unwrap()
            .contains("recorded answer")
    );

    // --- Replay run: responses come from the recording, never upstream ---
    let usage2 = UsageStore::with_path(dir.path().join("usage2.json")).unwrap();
    let replay_broker = EgressBroker::new_insecure_for_tests(usage2)
        .with_replay(ReplayCache::from_events(&events, ReplayMode::Loose));
    replay_broker
        .try_register(AgentPolicy {
            agent_name: "researcher".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec![format!("127.0.0.1:{}", upstream.port())],
            budget: None,
            tools_allowed: vec![],
            ..Default::default()
        })
        .await
        .unwrap();
    let replay_addr = serve(replay_broker).await;
    let replay_url = format!(
        "http://{}/egress/127.0.0.1:{}/v1/messages",
        replay_addr,
        upstream.port()
    );

    // A different path was never recorded.
    let other = client
        .post(format!(
            "http://{}/egress/127.0.0.1:{}/v1/other",
            replay_addr,
            upstream.port()
        ))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(other.status(), 410);

    let replayed = client.post(&replay_url).body("{}").send().await.unwrap();
    assert_eq!(replayed.status(), 200);
    assert_eq!(replayed.headers().get("x-qontain-replay").unwrap(), "1");
    assert_eq!(replayed.headers()["content-type"], "application/json");
    assert!(replayed.text().await.unwrap().contains("recorded answer"));

    // Cache exhausted -> 410, still no upstream contact
    let exhausted = client.post(&replay_url).body("{}").send().await.unwrap();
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
        .try_register(loopback_policy("rogue", None, vec![]))
        .await
        .unwrap();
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
    assert_eq!(events[0].kind, EventKind::EgressDenied);
    assert_eq!(events[0].outcome(), Some(Outcome::DeniedNotInAllowlist));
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
        .try_register(loopback_policy("researcher", None, vec![]))
        .await
        .unwrap();
    broker
        .try_add_wire(Wire {
            from_agent: "researcher".into(),
            channel: "findings".into(),
            to_agent: "coder".into(),
            to_addr: receiver.to_string(),
            key: WireKey::generate().unwrap(),
            schema: Some(serde_json::json!({
                "type": "object",
                "required": ["topic", "confidence"],
                "properties": {
                    "topic": {"type": "string"},
                    "confidence": {"type": "number"}
                }
            })),
        })
        .await
        .unwrap();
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
        .try_register(loopback_policy("researcher", None, vec![]))
        .await
        .unwrap();
    broker
        .try_add_wire(Wire {
            from_agent: "researcher".into(),
            channel: "findings".into(),
            to_agent: "coder".into(),
            to_addr: receiver.to_string(),
            key: WireKey::generate().unwrap(),
            schema: Some(serde_json::json!({"type": "object", "required": ["topic"]})),
        })
        .await
        .unwrap();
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

/// A tool backend that accepts the connection and drops it without replying.
async fn dead_tool_backend() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (sock, _) = listener.accept().await.unwrap();
            drop(sock);
        }
    });
    addr
}

fn tool_budget(max: u64) -> Budget {
    Budget {
        max_tokens: None,
        max_cost_usd: None,
        max_duration_secs: None,
        max_tool_calls: Some(max),
        max_concurrent_requests: None,
        on_exceed: BudgetAction::Stop,
        ..Default::default()
    }
}

#[tokio::test]
async fn failed_tool_calls_do_not_consume_the_tool_budget() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("usage.json");
    let dead = dead_tool_backend().await;
    let live = mock_tool_backend().await;
    let broker = EgressBroker::new_insecure_for_tests(UsageStore::with_path(path.clone()).unwrap())
        .with_tool_endpoint("flaky", &format!("http://{dead}/"))
        .with_tool_endpoint("ok", &format!("http://{live}/"));
    broker
        .try_register(loopback_policy(
            "worker",
            Some(tool_budget(1)),
            vec!["flaky".into(), "ok".into(), "nowhere".into()],
        ))
        .await
        .unwrap();
    let addr = serve(broker).await;
    let client = reqwest::Client::new();
    let call = |tool: &str| {
        client
            .post(format!("http://{addr}/tools/{tool}"))
            .body("x")
            .send()
    };

    // Neither a missing backend nor an unreachable one spends the one call.
    for _ in 0..3 {
        assert_eq!(call("nowhere").await.unwrap().status(), 501);
        assert_eq!(call("flaky").await.unwrap().status(), 502);
    }
    assert_eq!(
        UsageStore::with_path(path.clone())
            .unwrap()
            .get("worker")
            .unwrap()
            .tool_calls,
        0
    );
    assert_eq!(call("ok").await.unwrap().status(), 200);
    assert_eq!(call("ok").await.unwrap().status(), 429);
    assert_eq!(
        UsageStore::with_path(path)
            .unwrap()
            .get("worker")
            .unwrap()
            .tool_calls,
        1
    );
}

/// A backend that answers with `len` bytes.
async fn sized_backend(len: usize) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = axum::Router::new().fallback(move || async move { "y".repeat(len) });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

#[tokio::test]
async fn tool_and_channel_responses_over_the_body_limit_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let big = sized_backend(64 * 1024).await;
    let small = sized_backend(1000).await;
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    )
    .with_max_body_bytes(16 * 1024)
    .with_tool_endpoint("big", &format!("http://{big}/"))
    .with_tool_endpoint("small", &format!("http://{small}/"));
    broker
        .try_register(loopback_policy(
            "worker",
            None,
            vec!["big".into(), "small".into()],
        ))
        .await
        .unwrap();
    for (channel, to) in [("big", big), ("small", small)] {
        broker
            .try_add_wire(Wire {
                from_agent: "worker".into(),
                channel: channel.into(),
                to_agent: "peer".into(),
                to_addr: to.to_string(),
                key: WireKey::generate().unwrap(),
                schema: None,
            })
            .await
            .unwrap();
    }
    let addr = serve(broker).await;
    let client = reqwest::Client::new();
    for kind in ["tools", "channels"] {
        let big = client
            .post(format!("http://{addr}/{kind}/big"))
            .body("x")
            .send()
            .await
            .unwrap();
        assert_eq!(big.status(), 502, "{kind}");
        assert!(big.text().await.unwrap().contains("size limit"));
        let small = client
            .post(format!("http://{addr}/{kind}/small"))
            .body("x")
            .send()
            .await
            .unwrap();
        assert_eq!(small.status(), 200, "{kind}");
        assert_eq!(small.text().await.unwrap().len(), 1000);
    }
}

#[tokio::test]
async fn a_channel_whose_destination_drops_the_connection_is_a_502() {
    let dir = tempfile::tempdir().unwrap();
    let events_path = dir.path().join("run-drop.jsonl");
    let dead = dead_tool_backend().await;
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    );
    broker
        .attach_event_log(Arc::new(
            EventLog::create_at("run-drop", events_path.clone()).unwrap(),
        ))
        .await;
    broker
        .try_register(loopback_policy("worker", None, vec![]))
        .await
        .unwrap();
    broker
        .try_add_wire(Wire {
            from_agent: "worker".into(),
            channel: "out".into(),
            to_agent: "peer".into(),
            to_addr: dead.to_string(),
            key: WireKey::generate().unwrap(),
            schema: None,
        })
        .await
        .unwrap();
    let addr = serve(broker).await;
    let resp = reqwest::Client::new()
        .post(format!("http://{addr}/channels/out"))
        .body("x")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 502);
    let events = EventLog::read_at(&events_path).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].outcome(), Some(Outcome::DeliveryFailed));
}

#[tokio::test]
async fn a_channel_can_be_wired_to_one_destination_only() {
    let dir = tempfile::tempdir().unwrap();
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    );
    let wire = |to: &str| Wire {
        from_agent: "a".into(),
        channel: "out".into(),
        to_agent: to.into(),
        to_addr: "127.0.0.1:1".into(),
        key: WireKey::generate().unwrap(),
        schema: None,
    };
    broker.try_add_wire(wire("b")).await.unwrap();
    let err = broker.try_add_wire(wire("c")).await.unwrap_err();
    assert!(err.to_string().contains("already wired to 'b'"), "{err}");
}

#[tokio::test]
async fn replay_serves_the_recorded_content_type_and_refuses_truncated_recordings() {
    use qontain::state::events::Event;
    let recorded = |body: &str, truncated: bool| Event {
        seq: 0,
        ts_ms: 0,
        kind: EventKind::Egress,
        agent: "r".into(),
        detail: serde_json::json!({
            "method": "POST", "host": "api.example.com", "path": "v1/messages",
            "status": 200, "content_type": "text/event-stream",
            "response_body": body, "response_truncated": truncated,
        }),
        prev_hash: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    )
    .with_replay(ReplayCache::from_events(
        &[
            recorded("data: one\n\n", false),
            recorded("data: partial", true),
        ],
        ReplayMode::Loose,
    ));
    broker
        .try_register(AgentPolicy {
            agent_name: "r".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec!["api.example.com".into()],
            budget: None,
            tools_allowed: vec![],
            ..Default::default()
        })
        .await
        .unwrap();
    let addr = serve(broker).await;
    let client = reqwest::Client::new();
    let url = format!("http://{addr}/egress/api.example.com/v1/messages");

    let first = client.post(&url).body("{}").send().await.unwrap();
    assert_eq!(first.status(), 200);
    assert_eq!(first.headers()["content-type"], "text/event-stream");
    assert_eq!(first.text().await.unwrap(), "data: one\n\n");

    let truncated = client.post(&url).body("{}").send().await.unwrap();
    assert_eq!(truncated.status(), 409);

    // GET to the same path is a different request and was never recorded.
    assert_eq!(client.get(&url).send().await.unwrap().status(), 410);
}

/// The broker signs a delivery so that the receiving agent's SDK accepts
/// it, while a local process posting straight to the agent's port with a
/// claimed sender is refused before the handler runs.
#[tokio::test]
async fn wire_deliveries_are_signed_and_direct_posts_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let key = WireKey::generate().unwrap();
    let received = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = received.clone();
    let agent = qontain_sdk::AgentBuilder::new("writer")
        .port(0)
        .wire_key(key.expose())
        .channel("findings", move |message, source| {
            seen.lock().unwrap().push((message, source));
            async move { serde_json::json!({"ack": true}) }
        })
        .build()
        .bind()
        .await
        .unwrap();
    let agent_port = agent.local_addr().port();
    tokio::spawn(agent.serve());

    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage);
    broker
        .try_register(loopback_policy("researcher", None, vec![]))
        .await
        .unwrap();
    broker
        .try_add_wire(Wire {
            from_agent: "researcher".into(),
            channel: "findings".into(),
            to_agent: "writer".into(),
            to_addr: format!("127.0.0.1:{agent_port}"),
            schema: None,
            key: key.clone(),
        })
        .await
        .unwrap();
    let addr = serve(broker).await;
    let client = reqwest::Client::new();

    let delivered = client
        .post(format!("http://{addr}/channels/findings"))
        .body(r#"{"topic":"t"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(delivered.status(), 200);
    assert_eq!(
        *received.lock().unwrap(),
        vec![(
            serde_json::json!({"topic": "t"}),
            Some("researcher".to_string())
        )]
    );

    let forged = client
        .post(format!("http://127.0.0.1:{agent_port}/channels/findings"))
        .header("x-qontain-source-agent", "researcher")
        .header("x-qontain-channel", "findings")
        .body(r#"{"topic":"forged"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(forged.status(), 401);
    assert_eq!(received.lock().unwrap().len(), 1);
}

/// With QONTAIN_RECORDER_REQUIRED a tool call whose event cannot be written
/// gets 503, not its result, and every later request is refused up front.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_required_recorder_that_cannot_write_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let backend = mock_tool_backend().await;
    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage)
        .with_tool_endpoint("search", &format!("http://{backend}/"))
        .with_recorder_required(true);
    broker
        .attach_event_log(Arc::new(
            EventLog::create_at("run-full", "/dev/full".into()).unwrap(),
        ))
        .await;
    broker
        .try_register(loopback_policy("worker", None, vec!["search".into()]))
        .await
        .unwrap();
    let addr = serve(broker).await;
    let client = reqwest::Client::new();
    let call = || async {
        client
            .post(format!("http://{addr}/tools/search"))
            .body("{}")
            .send()
            .await
            .unwrap()
    };

    let first = call().await;
    assert_eq!(first.status(), 503);
    let body = first.text().await.unwrap();
    assert!(body.contains("QONTAIN_RECORDER_REQUIRED"), "{body}");
    assert!(!body.contains("tool-result"), "{body}");

    let second = call().await;
    assert_eq!(second.status(), 503);
    let egress = client
        .post(format!("http://{addr}/egress/api.example.com/v1"))
        .send()
        .await
        .unwrap();
    assert_eq!(egress.status(), 503);
    let channel = client
        .post(format!("http://{addr}/channels/out"))
        .send()
        .await
        .unwrap();
    assert_eq!(channel.status(), 503);
}

#[tokio::test]
async fn a_required_recorder_refuses_everything_until_one_is_attached() {
    let dir = tempfile::tempdir().unwrap();
    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage).with_recorder_required(true);
    broker
        .try_register(loopback_policy("worker", None, vec![]))
        .await
        .unwrap();
    let addr = serve(broker).await;
    let response = reqwest::Client::new()
        .post(format!("http://{addr}/tools/search"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 503);
}

#[tokio::test]
async fn tool_arguments_results_and_wire_messages_are_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let backend = mock_tool_backend().await;
    let receiver = mock_channel_receiver().await;
    let events_path = dir.path().join("run-rec.jsonl");
    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage)
        .with_tool_endpoint("search", &format!("http://{backend}/"));
    broker
        .attach_event_log(Arc::new(
            EventLog::create_at("run-rec", events_path.clone()).unwrap(),
        ))
        .await;
    broker
        .try_register(loopback_policy("worker", None, vec!["search".into()]))
        .await
        .unwrap();
    broker
        .try_add_wire(Wire {
            from_agent: "worker".into(),
            channel: "out".into(),
            to_agent: "sink".into(),
            to_addr: receiver.to_string(),
            schema: None,
            key: WireKey::generate().unwrap(),
        })
        .await
        .unwrap();
    let addr = serve(broker).await;
    let client = reqwest::Client::new();
    let tool = client
        .post(format!("http://{addr}/tools/search"))
        .body(r#"{"q":"rust"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(tool.status(), 200);
    let message = client
        .post(format!("http://{addr}/channels/out"))
        .body("the findings")
        .send()
        .await
        .unwrap();
    assert_eq!(message.status(), 200);

    let events = EventLog::read_at(&events_path).unwrap();
    let tool = &events[0].detail;
    assert_eq!(tool["request_body"], r#"{"q":"rust"}"#);
    assert_eq!(
        tool["request_sha256"],
        qontain::state::events::sha256_hex(br#"{"q":"rust"}"#)
    );
    assert!(
        tool["response_body"]
            .as_str()
            .unwrap()
            .contains("tool-result")
    );
    assert_eq!(tool["content_type"], "application/x-tool-result");
    let wire = &events[1].detail;
    assert_eq!(wire["message_body"], "the findings");
    assert_eq!(
        wire["message_sha256"],
        qontain::state::events::sha256_hex(b"the findings")
    );
    assert_eq!(wire["message_truncated"], false);
}

/// Strict replay answers only identical requests, from the recording, and
/// never reaches the upstream or the tool backend; a request that differs
/// is refused with 409 and recorded as a divergence.
#[tokio::test]
async fn strict_replay_serves_identical_requests_offline_and_records_divergence() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = mock_llm_upstream(
        r#"{"model":"claude-sonnet-4-5","content":[{"type":"text","text":"recorded answer"}],"usage":{"input_tokens":10,"output_tokens":5}}"#,
    )
    .await;
    let backend = mock_tool_backend().await;
    let host = format!("127.0.0.1:{}", upstream.port());
    let policy = || AgentPolicy {
        agent_name: "researcher".into(),
        source_ips: vec!["127.0.0.1".into()],
        allowed_hosts: vec![host.clone()],
        tools_allowed: vec!["search".into()],
        ..Default::default()
    };
    let client = reqwest::Client::new();

    // Recording run.
    let recorded_path = dir.path().join("run-live.jsonl");
    let usage = UsageStore::with_path(dir.path().join("u1.json")).unwrap();
    let live = EgressBroker::new_insecure_for_tests(usage)
        .with_tool_endpoint("search", &format!("http://{backend}/"));
    live.attach_event_log(Arc::new(
        EventLog::create_at("run-live", recorded_path.clone()).unwrap(),
    ))
    .await;
    live.try_register(policy()).await.unwrap();
    let live = serve(live).await;
    let prompt = r#"{"messages":[{"role":"user","content":"hi"}]}"#;
    let sent = client
        .post(format!("http://{live}/egress/{host}/v1/messages?beta=1"))
        .body(prompt)
        .send()
        .await
        .unwrap();
    assert_eq!(sent.status(), 200);
    let _ = sent.text().await.unwrap();
    let tool = client
        .post(format!("http://{live}/tools/search"))
        .body(r#"{"q":"rust"}"#)
        .send()
        .await
        .unwrap();
    let live_result = tool.text().await.unwrap();
    assert!(live_result.contains("tool-result"), "{live_result}");

    // Replay run: no tool backend configured, so a live call would fail.
    let events = EventLog::read_at(&recorded_path).unwrap();
    let replay_path = dir.path().join("run-replay.jsonl");
    let usage = UsageStore::with_path(dir.path().join("u2.json")).unwrap();
    let replay = EgressBroker::new_insecure_for_tests(usage)
        .with_replay(ReplayCache::from_events(&events, ReplayMode::Strict));
    replay
        .attach_event_log(Arc::new(
            EventLog::create_at("run-replay", replay_path.clone()).unwrap(),
        ))
        .await;
    replay.try_register(policy()).await.unwrap();
    let replay = serve(replay).await;

    let tool = client
        .post(format!("http://{replay}/tools/search"))
        .body(r#"{"q":"rust"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(tool.status(), 200);
    assert_eq!(tool.headers()["x-qontain-replay"], "1");
    assert_eq!(tool.text().await.unwrap(), live_result);

    let changed = client
        .post(format!("http://{replay}/egress/{host}/v1/messages?beta=1"))
        .body(r#"{"messages":[{"role":"user","content":"a new prompt"}]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(changed.status(), 409);
    let refusal: serde_json::Value = changed.json().await.unwrap();
    assert_eq!(refusal["error"]["type"], "qontain_egress_denied");
    assert_eq!(refusal["error"]["detail"]["differed"], "request_body");

    let other_query = client
        .post(format!("http://{replay}/egress/{host}/v1/messages?beta=2"))
        .body(prompt)
        .send()
        .await
        .unwrap();
    assert_eq!(other_query.status(), 409);

    let same = client
        .post(format!("http://{replay}/egress/{host}/v1/messages?beta=1"))
        .body(prompt)
        .send()
        .await
        .unwrap();
    assert_eq!(same.status(), 200);
    assert!(same.text().await.unwrap().contains("recorded answer"));

    let other_tool_call = client
        .post(format!("http://{replay}/tools/search"))
        .body(r#"{"q":"go"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(other_tool_call.status(), 409);

    let divergences: Vec<_> = EventLog::read_at(&replay_path)
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == EventKind::ReplayDivergence)
        .collect();
    assert_eq!(divergences.len(), 3);
    assert_eq!(divergences[0].outcome(), Some(Outcome::ReplayDiverged));
    assert_eq!(divergences[0].detail["surface"], "egress");
    assert_eq!(divergences[0].detail["differed"], "request_body");
    assert_eq!(divergences[1].detail["differed"], "query");
    assert_eq!(divergences[2].detail["surface"], "tool");
    assert_eq!(divergences[2].detail["tool"], "search");
    assert_eq!(
        divergences[2].detail["expected_sha256"],
        serde_json::Value::Null,
        "the only recorded call was answered already"
    );
}
