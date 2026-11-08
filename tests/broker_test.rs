use qontain::network::broker::{AgentPolicy, EgressBroker};
use qontain::spec::{Budget, BudgetAction};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;

/// Spin up a mock "LLM API" upstream that returns an Anthropic-style body.
async fn mock_upstream() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let app = axum::Router::new().route(
        "/v1/messages",
        axum::routing::post(|| async {
            (
                axum::http::StatusCode::OK,
                [("content-type", "application/json")],
                r#"{"id":"msg_01","model":"claude-sonnet-4-5","content":[],"usage":{"input_tokens":600,"output_tokens":400}}"#,
            )
        }),
    );

    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (addr, handle)
}

/// Start a broker (insecure/http mode for tests) and return its address.
async fn start_broker(usage_path: std::path::PathBuf, policies: Vec<AgentPolicy>) -> SocketAddr {
    let usage = UsageStore::with_path(usage_path).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage);
    for policy in policies {
        broker.try_register(policy).await.unwrap();
    }
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });
    addr
}

fn policy(upstream: &SocketAddr, budget: Option<Budget>) -> AgentPolicy {
    AgentPolicy {
        agent_name: "test-agent".into(),
        // Tests connect from loopback
        source_ips: vec!["127.0.0.1".into()],
        allowed_hosts: vec![format!("127.0.0.1:{}", upstream.port())],
        budget,
        tools_allowed: vec!["web-search".into()],
        ..Default::default()
    }
}

fn egress_url(broker: &SocketAddr, upstream: &SocketAddr, path: &str) -> String {
    format!(
        "http://{}/egress/127.0.0.1:{}/{}",
        broker,
        upstream.port(),
        path
    )
}

#[tokio::test]
async fn broker_relays_allowed_request_and_meters_tokens() {
    let dir = tempfile::tempdir().unwrap();
    let usage_path = dir.path().join("usage.json");
    let (upstream, _h) = mock_upstream().await;
    let broker = start_broker(usage_path.clone(), vec![policy(&upstream, None)]).await;

    let client = reqwest::Client::new();
    let resp = client
        .post(egress_url(&broker, &upstream, "v1/messages"))
        .body(r#"{"model":"claude-sonnet-4-5","messages":[]}"#)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    assert!(body.contains("input_tokens"));

    // Token usage was extracted from the upstream response and persisted
    let usage = UsageStore::with_path(usage_path)
        .unwrap()
        .get("test-agent")
        .unwrap();
    assert_eq!(usage.prompt_tokens, 600);
    assert_eq!(usage.completion_tokens, 400);
    assert_eq!(usage.requests, 1);
    assert!(usage.cost_usd > 0.0);
}

#[tokio::test]
async fn broker_denies_unknown_source() {
    let dir = tempfile::tempdir().unwrap();
    let (upstream, _h) = mock_upstream().await;
    // No policies registered at all -> loopback is an unknown source
    let broker = start_broker(dir.path().join("usage.json"), vec![]).await;

    let client = reqwest::Client::new();
    let resp = client
        .post(egress_url(&broker, &upstream, "v1/messages"))
        .body("{}")
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 403);
    assert!(resp.text().await.unwrap().contains("unknown source"));
}

#[tokio::test]
async fn broker_denies_host_not_in_allowlist() {
    let dir = tempfile::tempdir().unwrap();
    let (upstream, _h) = mock_upstream().await;
    let broker = start_broker(dir.path().join("usage.json"), vec![policy(&upstream, None)]).await;

    // Allowed host is 127.0.0.1:<upstream port>; ask for evil.example instead
    let client = reqwest::Client::new();
    let url = format!("http://{}/egress/evil.example.com/steal", broker);
    let resp = client.post(url).body("{}").send().await.unwrap();

    assert_eq!(resp.status(), 403);
    assert!(resp.text().await.unwrap().contains("allowlist"));
}

#[tokio::test]
async fn broker_denies_request_once_token_budget_exhausted() {
    let dir = tempfile::tempdir().unwrap();
    let usage_path = dir.path().join("usage.json");
    let (upstream, _h) = mock_upstream().await;

    let budget = Budget {
        max_tokens: Some(2200), // upstream returns 1000 tokens per call
        max_cost_usd: None,
        max_duration_secs: None,
        max_tool_calls: None,
        max_concurrent_requests: None,
        on_exceed: BudgetAction::Stop,
        ..Default::default()
    };
    let broker = start_broker(usage_path.clone(), vec![policy(&upstream, Some(budget))]).await;

    let client = reqwest::Client::new();
    let url = egress_url(&broker, &upstream, "v1/messages");
    // Each request is estimated at 4 (body) + 100 (max_tokens) tokens.
    let body = r#"{"max_tokens":100}"#;

    // Recorded usage plus the estimate stays within 2200 after 0, 1000 and
    // 2000 recorded tokens.
    for _ in 0..3 {
        let r = client.post(&url).body(body).send().await.unwrap();
        assert_eq!(r.status(), 200);
        let _ = r.bytes().await;
    }

    // 3000 recorded: denied before anything reaches the upstream.
    let r4 = client.post(&url).body(body).send().await.unwrap();
    assert_eq!(r4.status(), 429);
    assert!(r4.text().await.unwrap().contains("budget exhausted"));

    let usage = UsageStore::with_path(usage_path)
        .unwrap()
        .get("test-agent")
        .unwrap();
    assert_eq!(usage.requests, 3);
    assert_eq!(usage.total_tokens(), 3000);
}

#[tokio::test]
async fn a_request_whose_own_estimate_exceeds_the_budget_is_denied() {
    let dir = tempfile::tempdir().unwrap();
    let (upstream, _h) = mock_upstream().await;
    let budget = Budget {
        max_tokens: Some(1000),
        max_cost_usd: None,
        max_duration_secs: None,
        max_tool_calls: None,
        max_concurrent_requests: None,
        on_exceed: BudgetAction::Stop,
        ..Default::default()
    };
    let broker = start_broker(
        dir.path().join("usage.json"),
        vec![policy(&upstream, Some(budget))],
    )
    .await;
    let client = reqwest::Client::new();
    let url = egress_url(&broker, &upstream, "v1/messages");

    // Nothing spent yet, but asking for up to 5000 output tokens could blow
    // a 1000-token budget on its own.
    let r = client
        .post(&url)
        .body(r#"{"max_tokens":5000}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 429);
    let r = client
        .post(&url)
        .body(r#"{"max_tokens":500}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
}

#[tokio::test]
async fn broker_denies_on_cost_budget() {
    let dir = tempfile::tempdir().unwrap();
    let usage_path = dir.path().join("usage.json");
    let (upstream, _h) = mock_upstream().await;

    // Pre-load usage so the cost ceiling is already hit
    UsageStore::with_path(usage_path.clone())
        .unwrap()
        .record("test-agent", 0, 0, 5.0, 0, 0)
        .unwrap();

    let budget = Budget {
        max_tokens: None,
        max_cost_usd: Some(1.0),
        max_duration_secs: None,
        max_tool_calls: None,
        max_concurrent_requests: None,
        on_exceed: BudgetAction::Stop,
        ..Default::default()
    };
    let broker = start_broker(usage_path, vec![policy(&upstream, Some(budget))]).await;

    let client = reqwest::Client::new();
    let resp = client
        .post(egress_url(&broker, &upstream, "v1/messages"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 429);
}

#[tokio::test]
async fn broker_healthz_responds() {
    let dir = tempfile::tempdir().unwrap();
    let broker = start_broker(dir.path().join("usage.json"), vec![]).await;

    let resp = reqwest::get(format!("http://{}/healthz", broker))
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn unregister_removes_agent_policy() {
    let dir = tempfile::tempdir().unwrap();
    let (upstream, _h) = mock_upstream().await;

    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage);
    broker.try_register(policy(&upstream, None)).await.unwrap();
    broker.unregister("test-agent").await;

    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });

    let client = reqwest::Client::new();
    let resp = client
        .post(egress_url(&addr, &upstream, "v1/messages"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
}

#[tokio::test]
async fn broker_returns_bad_gateway_when_upstream_is_down() {
    let dir = tempfile::tempdir().unwrap();
    // Reserve a port then free it so nothing listens there
    let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead);

    let broker = start_broker(
        dir.path().join("usage.json"),
        vec![policy(&dead_addr, None)],
    )
    .await;

    let client = reqwest::Client::new();
    let resp = client
        .post(egress_url(&broker, &dead_addr, "v1/messages"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 502);
}

#[tokio::test]
async fn allowlisted_domains_do_not_admit_lookalike_hosts() {
    let dir = tempfile::tempdir().unwrap();
    let broker = start_broker(
        dir.path().join("usage.json"),
        vec![AgentPolicy {
            agent_name: "a".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec!["anthropic.com".into()],
            budget: None,
            tools_allowed: vec![],
            ..Default::default()
        }],
    )
    .await;
    let client = reqwest::Client::new();
    for host in [
        "evil-anthropic.com",
        "anthropic.com.evil.com",
        "anthropiccom",
        "com",
    ] {
        let resp = client
            .post(format!("http://{broker}/egress/{host}/v1/messages"))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403, "{host}");
        assert!(resp.text().await.unwrap().contains("allowlist"), "{host}");
    }
    // Subdomains on a label boundary are allowed (no request is sent here:
    // these names do not resolve in tests).
    let allow = ["anthropic.com".to_string()];
    assert!(qontain::network::broker::host_allowed(
        &allow,
        "api.anthropic.com"
    ));
    assert!(!qontain::network::broker::host_allowed(
        &allow,
        "evil-anthropic.com"
    ));
}

#[tokio::test]
async fn re_registering_an_agent_drops_its_previous_addresses() {
    let dir = tempfile::tempdir().unwrap();
    let (upstream, _h) = mock_upstream().await;
    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage);
    let mut first = policy(&upstream, None);
    first.source_ips = vec!["127.0.0.1".into(), "10.9.9.9".into()];
    broker.try_register(first).await.unwrap();
    let mut moved = policy(&upstream, None);
    moved.source_ips = vec!["10.9.9.10".into()];
    broker.try_register(moved).await.unwrap();

    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });
    let resp = reqwest::Client::new()
        .post(egress_url(&addr, &upstream, "v1/messages"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        403,
        "the agent's old address is still attributed to it"
    );
    assert!(resp.text().await.unwrap().contains("unknown source"));
}

#[tokio::test]
async fn an_address_cannot_be_attributed_to_two_agents() {
    let dir = tempfile::tempdir().unwrap();
    let (upstream, _h) = mock_upstream().await;
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    );
    broker.try_register(policy(&upstream, None)).await.unwrap();
    let mut other = policy(&upstream, None);
    other.agent_name = "impostor".into();
    let err = broker.try_register(other.clone()).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("already attributed to agent 'test-agent'"),
        "{err}"
    );

    // The reserved label for unattributed requests cannot name an agent.
    other.agent_name = qontain::network::broker::UNKNOWN_AGENT.into();
    other.source_ips = vec!["10.1.1.1".into()];
    assert!(broker.try_register(other).await.is_err());

    // The refused registration changed nothing: requests are still the
    // original agent's.
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });
    let resp = reqwest::Client::new()
        .post(egress_url(&addr, &upstream, "v1/messages"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        UsageStore::with_path(dir.path().join("u.json"))
            .unwrap()
            .get("test-agent")
            .unwrap()
            .requests,
        1
    );
}

#[tokio::test]
async fn huge_response_body_is_truncated_in_recorder_but_relayed_whole() {
    use qontain::state::events::EventLog;
    let dir = tempfile::tempdir().unwrap();
    let events_path = dir.path().join("run-big.jsonl");

    // Upstream returns a 1 MB body (> 256 KB recorder cap).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let app = axum::Router::new().route(
            "/big",
            axum::routing::post(|| async { "x".repeat(1024 * 1024) }),
        );
        axum::serve(listener, app).await.unwrap();
    });

    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage);
    let log = std::sync::Arc::new(EventLog::create_at("run-big", events_path.clone()).unwrap());
    broker.attach_event_log(log).await;
    broker
        .try_register(AgentPolicy {
            agent_name: "a".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec![format!("127.0.0.1:{}", up.port())],
            budget: None,
            tools_allowed: vec![],
            ..Default::default()
        })
        .await
        .unwrap();
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });

    let resp = reqwest::Client::new()
        .post(format!(
            "http://{}/egress/127.0.0.1:{}/big",
            addr,
            up.port()
        ))
        .body("{}")
        .send()
        .await
        .unwrap();
    // Agent still gets the FULL 1 MB body.
    assert_eq!(resp.text().await.unwrap().len(), 1024 * 1024);

    // But the recorder stored at most the cap.
    let events = EventLog::read_at(&events_path).unwrap();
    let egress = events.iter().find(|e| e.kind == "egress").unwrap();
    let stored = egress
        .detail
        .get("response_body")
        .unwrap()
        .as_str()
        .unwrap();
    assert!(
        stored.len() <= 256 * 1024,
        "recorded body not truncated: {}",
        stored.len()
    );
    assert_eq!(egress.detail.get("response_truncated").unwrap(), true);
}

#[tokio::test]
async fn egress_to_a_host_root_is_policy_checked_and_relayed() {
    let dir = tempfile::tempdir().unwrap();
    let (upstream, _h) = mock_upstream().await;
    let broker = start_broker(dir.path().join("usage.json"), vec![policy(&upstream, None)]).await;
    let client = reqwest::Client::new();

    for url in [
        format!("http://{}/egress/evil.example.com", broker),
        format!("http://{}/egress/evil.example.com/", broker),
    ] {
        let resp = client.post(&url).body("{}").send().await.unwrap();
        assert_eq!(resp.status(), 403, "{url}");
    }

    // The mock upstream has no "/" route, so its 404 proves the request
    // was relayed; without the root route the broker itself would 404 with
    // its own empty body.
    let resp = client
        .post(egress_url(&broker, &upstream, ""))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
    let _ = resp.bytes().await;
    let usage = UsageStore::with_path(dir.path().join("usage.json"))
        .unwrap()
        .get("test-agent")
        .unwrap();
    assert_eq!(usage.requests, 1, "root request was not metered");
}

#[tokio::test]
async fn requests_during_registration_wait_for_the_agent_policy() {
    let dir = tempfile::tempdir().unwrap();
    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = std::sync::Arc::new(EgressBroker::new_insecure_for_tests(usage));
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });
    let client = reqwest::Client::new();
    let url = format!("http://{addr}/egress/evil.example.com/x");

    // Nothing pending: an unknown source is refused at once.
    let started = std::time::Instant::now();
    let resp = client.post(&url).body("{}").send().await.unwrap();
    assert_eq!(resp.status(), 403);
    assert!(resp.text().await.unwrap().contains("unknown source"));
    assert!(started.elapsed() < std::time::Duration::from_secs(1));

    // An agent is starting: its first request waits and is attributed.
    let guard = broker.expect_registration();
    let late = broker.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        late.try_register(AgentPolicy {
            agent_name: "late".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec![],
            budget: None,
            tools_allowed: vec![],
            ..Default::default()
        })
        .await
        .unwrap();
        drop(guard);
    });
    let resp = client.post(&url).body("{}").send().await.unwrap();
    assert_eq!(resp.status(), 403);
    assert!(resp.text().await.unwrap().contains("allowlist"));

    // With the guard gone nothing is pending: an unknown source is again
    // refused at once.
    broker.unregister("late").await;
    let started = std::time::Instant::now();
    let resp = client
        .post(format!("http://{addr}/tools/x"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    assert!(resp.text().await.unwrap().contains("unknown source"));
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
}

#[tokio::test]
async fn a_start_that_fails_ends_the_wait_as_soon_as_its_guard_drops() {
    let dir = tempfile::tempdir().unwrap();
    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = std::sync::Arc::new(EgressBroker::new_insecure_for_tests(usage));
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });

    let guard = broker.expect_registration();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        // The agent never started; nothing is registered.
        drop(guard);
    });
    let started = std::time::Instant::now();
    let resp = reqwest::Client::new()
        .post(format!("http://{addr}/egress/example.com/x"))
        .body("{}")
        .send()
        .await
        .unwrap();
    let waited = started.elapsed();
    assert_eq!(resp.status(), 403);
    assert!(resp.text().await.unwrap().contains("unknown source"));
    assert!(
        waited >= std::time::Duration::from_millis(250),
        "did not wait: {waited:?}"
    );
    assert!(
        waited < std::time::Duration::from_secs(2),
        "kept waiting after the start was abandoned: {waited:?}"
    );
}
