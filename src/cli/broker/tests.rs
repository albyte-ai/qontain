use super::*;

#[tokio::test]
async fn a_conflicting_config_fails_instead_of_being_half_applied() {
    let dir = tempfile::tempdir().unwrap();
    let agent = |name: &str| qontain::spec::broker::AgentConfig {
        name: name.into(),
        source_ips: vec!["10.0.0.5".into()],
        outbound: vec![],
        tools: vec![],
        budget: None,
        credentials: Default::default(),
        unmetered: vec![],
        record: Default::default(),
        mcp: Default::default(),
    };
    let shared_ip = BrokerConfig {
        agents: vec![agent("a"), agent("b")],
        wires: vec![],
        max_total_cost_usd: None,
        prices: Default::default(),
        budget_store: None,
    };
    let broker = EgressBroker::new_insecure_for_tests(usage_store(&dir));
    let err = apply_config(&shared_ip, &broker).await.unwrap_err();
    assert!(format!("{err:#}").contains("10.0.0.5"), "{err:#}");

    let key_file = dir.path().join("wire.key");
    std::fs::write(&key_file, "k".repeat(32)).unwrap();
    let wire = || qontain::spec::broker::WireConfig {
        from: "a.out".into(),
        to: "b".into(),
        to_addr: "127.0.0.1:9".into(),
        schema: None,
        key: qontain::spec::broker::WireKeySource {
            from_env: None,
            from_file: Some(key_file.to_string_lossy().into_owned()),
        },
    };
    let duplicate_wire = BrokerConfig {
        agents: vec![],
        wires: vec![wire(), wire()],
        max_total_cost_usd: None,
        prices: Default::default(),
        budget_store: None,
    };
    let broker = EgressBroker::new_insecure_for_tests(usage_store(&dir));
    let err = apply_config(&duplicate_wire, &broker).await.unwrap_err();
    assert!(err.to_string().contains("already wired"), "{err}");
}

fn usage_store(dir: &tempfile::TempDir) -> UsageStore {
    UsageStore::with_path(dir.path().join("u.json")).unwrap()
}

#[test]
fn aggregate_breaker_trips_only_when_ceiling_reached() {
    let dir = tempfile::tempdir().unwrap();
    let usage = usage_store(&dir);
    usage.record("a", 0, 0, 3.0, 0, 0).unwrap();
    usage.record("b", 0, 0, 3.0, 0, 0).unwrap();
    let agents = vec!["a".to_string(), "b".to_string()];
    let breaker = AtomicBool::new(false);

    assert!(!check_and_trip_breaker(&usage, &agents, 10.0, &breaker));
    assert!(!breaker.load(Ordering::Relaxed));

    assert!(check_and_trip_breaker(&usage, &agents, 5.0, &breaker));
    assert!(breaker.load(Ordering::Relaxed));
}

#[test]
fn breaker_trips_again_after_a_reset_while_over_the_ceiling() {
    let dir = tempfile::tempdir().unwrap();
    let usage = usage_store(&dir);
    usage.record("a", 0, 0, 6.0, 0, 0).unwrap();
    let agents = vec!["a".to_string()];
    let breaker = AtomicBool::new(false);
    assert!(check_and_trip_breaker(&usage, &agents, 5.0, &breaker));

    // An operator resets it; spend is still over the ceiling.
    breaker.store(false, Ordering::Relaxed);
    assert!(check_and_trip_breaker(&usage, &agents, 5.0, &breaker));
    assert!(breaker.load(Ordering::Relaxed));
}

#[tokio::test]
async fn the_breaker_task_keeps_watching_after_a_trip() {
    let home = tempfile::tempdir().unwrap();
    let usage = usage_store(&home);
    usage.record("a", 0, 0, 6.0, 0, 0).unwrap();
    let breaker = std::sync::Arc::new(AtomicBool::new(false));
    let watched = breaker.clone();
    let agents = vec!["a".to_string()];
    let task = tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            check_and_trip_breaker(&usage, &agents, 5.0, &watched);
        }
    });
    for _ in 0..3 {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !breaker.load(Ordering::Relaxed) {
            assert!(
                std::time::Instant::now() < deadline,
                "breaker never re-tripped"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        breaker.store(false, Ordering::Relaxed);
    }
    task.abort();
}

#[test]
fn public_bind_needs_a_token_or_explicit_opt_in() {
    let public: SocketAddr = "0.0.0.0:9900".parse().unwrap();
    let loopback: SocketAddr = "127.0.0.1:9900".parse().unwrap();
    let err = check_bind(public, false, false).unwrap_err().to_string();
    assert!(err.contains("QONTAIN_BROKER_TOKEN"), "{err}");
    assert!(check_bind(public, true, false).is_ok());
    assert!(check_bind(public, false, true).is_ok());
    assert!(check_bind(loopback, false, false).is_ok());
    assert!(check_bind("[::1]:1".parse().unwrap(), false, false).is_ok());
}

/// An upstream that answers POST /v1/messages.
async fn upstream() -> SocketAddr {
    let up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = up.local_addr().unwrap();
    tokio::spawn(async move {
        let app = axum::Router::new().route("/v1/messages", axum::routing::post(|| async { "ok" }));
        axum::serve(up, app).await.unwrap();
    });
    addr
}

#[tokio::test]
async fn apply_registers_policy_so_broker_attributes_and_allows() {
    let up_addr = upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = BrokerConfig::parse(&format!(
        "agents:\n  - name: a\n    source_ips: [\"127.0.0.1\"]\n    outbound: [\"127.0.0.1:{}\"]\n",
        up_addr.port()
    ))
    .unwrap();

    let broker = EgressBroker::new_insecure_for_tests(usage_store(&dir));
    apply_config(&cfg, &broker).await.unwrap();
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });

    let c = reqwest::Client::new();
    let ok = c
        .post(format!(
            "http://{addr}/egress/127.0.0.1:{}/v1/messages",
            up_addr.port()
        ))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
    let _ = ok.bytes().await;

    let denied = c
        .post(format!("http://{addr}/egress/evil.com/x"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 403);
}

#[tokio::test]
async fn applied_wires_deliver_only_conforming_messages() {
    let dir = tempfile::tempdir().unwrap();
    let inbox = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let inbox_addr = inbox.local_addr().unwrap();
    tokio::spawn(async move {
        let app = axum::Router::new().fallback(|| async { "delivered" });
        axum::serve(inbox, app).await.unwrap();
    });
    let key_file = dir.path().join("coder.key");
    std::fs::write(&key_file, "k".repeat(32)).unwrap();
    let key_file = key_file.display();
    let cfg = BrokerConfig::parse(&format!(
        r#"
agents:
  - name: researcher
    source_ips: ["127.0.0.1"]
  - name: coder
    source_ips: ["127.0.0.2"]
wires:
  - from: researcher.findings
    to: coder
    to_addr: "{inbox_addr}"
    key: {{from_file: "{key_file}"}}
    schema:
      type: object
      required: [topic]
      additionalProperties: false
      properties:
        topic: {{type: string}}
"#
    ))
    .unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage_store(&dir));
    apply_config(&cfg, &broker).await.unwrap();
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });

    let send = |body: &'static str| {
        let url = format!("http://{addr}/channels/findings");
        async move {
            reqwest::Client::new()
                .post(url)
                .header("content-type", "application/json")
                .body(body)
                .send()
                .await
                .unwrap()
                .status()
        }
    };
    assert_eq!(send(r#"{"topic":"x"}"#).await, 200);
    assert_eq!(send(r#"{"topic":"x","extra":1}"#).await, 422);
    assert_eq!(send(r#"{}"#).await, 422);
}

#[tokio::test]
async fn a_configs_mcp_servers_are_registered_with_their_credentials_read_first() {
    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join("issues.token");
    std::fs::write(&secret, "mcp-token").unwrap();
    let config = |path: &std::path::Path| {
        BrokerConfig::parse(&format!(
            "agents:\n  - name: a\n    source_ips: [10.0.0.5]\n    mcp:\n      issues:\n        \
             url: https://mcp.example.com/mcp\n        tools: [search]\n        \
             credential: {{header: authorization, from_file: {}}}\n",
            path.display()
        ))
        .unwrap()
    };
    let broker = EgressBroker::new_insecure_for_tests(usage_store(&dir));
    apply_config(&config(&secret), &broker).await.unwrap();

    let missing = dir.path().join("missing.token");
    let err = apply_config(&config(&missing), &broker).await.unwrap_err();
    let err = format!("{err:#}");
    assert!(err.starts_with("agent 'a': MCP server issues: "), "{err}");
    assert!(err.contains("missing.token"), "{err}");
}
