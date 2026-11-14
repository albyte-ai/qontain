use qontain::dashboard;
use qontain::state::events::EventLog;
use qontain::state::supervisor::{self, SupervisorState};
use qontain::state::usage::UsageStore;
use qontain::state::{AgentState, StateStore};
use std::net::SocketAddr;

/// Answers GET /control/breaker like a broker whose breaker is tripped.
async fn fake_broker() -> u16 {
    let app = axum::Router::new().route(
        "/control/breaker",
        axum::routing::get(|| async { axum::Json(serde_json::json!({ "tripped": true })) }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    port
}

async fn get(addr: SocketAddr, path: &str, host: &str) -> reqwest::Response {
    reqwest::Client::new()
        .get(format!("http://{addr}{path}"))
        .header("host", host)
        .send()
        .await
        .unwrap()
}

/// One test: HOME is process-wide, so all state-backed checks share it.
#[tokio::test]
async fn dashboard_serves_fleet_state_to_loopback_only() {
    let home = tempfile::tempdir().unwrap().keep();
    unsafe {
        std::env::set_var("HOME", &home);
        std::env::remove_var("QONTAIN_BROKER_TOKEN");
    }

    let state = StateStore::new().unwrap();
    state
        .register_agent(AgentState {
            id: std::process::id().to_string(),
            name: "worker".into(),
            image: "worker:1".into(),
            pid: std::process::id(),
            ports: vec![(8080, 80)],
            started_at: "0".into(),
            isolation: "microvm".into(),
            cgroup_path: None,
            container_ip: None,
            ..Default::default()
        })
        .unwrap();
    let usage = UsageStore::new().unwrap();
    usage.record("worker", 900, 100, 0.42, 0, 0).unwrap();
    usage.record_tool_call("worker").unwrap();

    let compose = home.join("qontain-compose.yaml");
    std::fs::write(
        &compose,
        "agents:\n  worker:\n    image: worker:1\n    budget:\n      max_tokens: 1000\n      max_tool_calls: 4\n",
    )
    .unwrap();
    supervisor::write(&SupervisorState {
        pid: std::process::id(),
        broker_port: Some(fake_broker().await),
        compose_file: compose.to_string_lossy().into_owned(),
        started_at: 1,
        state_file: None,
    })
    .unwrap();

    let log = EventLog::create("run-feed").unwrap();
    for i in 0..5 {
        log.append(
            qontain::state::events::EventKind::ToolCall,
            qontain::state::events::Outcome::Ok,
            "worker",
            serde_json::json!({ "tool": "lookup", "n": i }),
        );
    }
    let recorded = EventLog::create("run-bodies").unwrap();
    recorded.append(
        qontain::state::events::EventKind::Egress,
        qontain::state::events::Outcome::Ok,
        "worker",
        serde_json::json!({
            "host": "api.anthropic.com",
            "response_body": "the model's answer",
            "request_body": "the prompt",
        }),
    );

    let snapshot = dashboard::snapshot().await.unwrap();
    assert_eq!(snapshot.agents.len(), 1);
    assert!(snapshot.agents[0].running);

    // A pid reused by another process (different start time) is not the
    // agent: the dashboard must not show it running.
    let mut recycled = state.get_agent("worker").unwrap().unwrap();
    recycled.pid_start_time = recycled.pid_start_time.map(|t| t + 1).or(Some(1));
    state.register_agent(recycled).unwrap();
    assert!(!dashboard::snapshot().await.unwrap().agents[0].running);
    let worker = &snapshot.usage[0];
    assert_eq!(
        (
            worker.agent.as_str(),
            worker.prompt_tokens,
            worker.tool_calls
        ),
        ("worker", 900, 1)
    );
    let budget = worker
        .budget
        .as_ref()
        .expect("budget comes from the compose file");
    assert_eq!(
        (budget.max_tokens, budget.max_tool_calls),
        (Some(1000), Some(4))
    );
    assert_eq!(snapshot.runs.len(), 1);
    assert_eq!(snapshot.runs[0].breaker_tripped, Some(true));
    assert_eq!(snapshot.recordings.len(), 2);
    assert!(snapshot.recordings.contains(&"run-feed".to_string()));

    let bodies = dashboard::recent_events("run-bodies", 10).unwrap();
    assert_eq!(bodies[0].detail["host"], "api.anthropic.com");
    assert!(bodies[0].detail.get("response_body").is_none());
    assert!(bodies[0].detail.get("request_body").is_none());

    let events = dashboard::recent_events("run-feed", 2).unwrap();
    assert_eq!(
        events
            .iter()
            .map(|e| e.detail["n"].as_i64().unwrap())
            .collect::<Vec<_>>(),
        [3, 4]
    );
    assert!(dashboard::recent_events("../../etc/passwd", 10).is_err());

    // Over HTTP
    let listener = dashboard::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, dashboard::router()).await.unwrap() });
    let local = format!("127.0.0.1:{}", addr.port());

    let index = get(addr, "/", &local).await;
    assert_eq!(index.status(), 200);
    let csp = index.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        csp.contains("default-src 'self'") && csp.contains("frame-ancestors 'none'"),
        "{csp}"
    );
    assert_eq!(index.headers()["x-content-type-options"], "nosniff");
    assert!(
        index
            .text()
            .await
            .unwrap()
            .contains("<script src=\"/app.js\"")
    );
    assert_eq!(
        get(addr, "/app.js", &local).await.headers()["content-type"],
        "text/javascript; charset=utf-8"
    );
    let favicon = get(addr, "/favicon.svg", &local).await;
    assert_eq!(favicon.headers()["content-type"], "image/svg+xml");
    assert!(favicon.text().await.unwrap().starts_with("<svg"));

    let api = get(addr, "/api/snapshot", "localhost:7300").await;
    assert_eq!(api.status(), 200);
    assert_eq!(api.headers()["cache-control"], "no-store");
    let body: serde_json::Value = api.json().await.unwrap();
    assert_eq!(body["usage"][0]["budget"]["max_tokens"], 1000);
    assert_eq!(body["runs"][0]["breaker_tripped"], true);

    let events: serde_json::Value = get(addr, "/api/runs/run-feed/events?limit=3", &local)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(events.as_array().unwrap().len(), 3);
    let bodies = get(addr, "/api/runs/run-bodies/events", &local)
        .await
        .text()
        .await
        .unwrap();
    assert!(bodies.contains("api.anthropic.com"), "{bodies}");
    assert!(!bodies.contains("the model's answer"), "{bodies}");
    assert!(!bodies.contains("the prompt"), "{bodies}");
    assert_eq!(
        get(addr, "/api/runs/..%2Fsecret/events", &local)
            .await
            .status(),
        404
    );

    // DNS rebinding: a page on another origin resolving to 127.0.0.1
    assert_eq!(
        get(addr, "/api/snapshot", "evil.example.com")
            .await
            .status(),
        403
    );
    assert_eq!(
        get(addr, "/", "127.0.0.1.evil.example.com").await.status(),
        403
    );

    let post = reqwest::Client::new()
        .post(format!("http://{addr}/api/snapshot"))
        .header("host", &local)
        .send()
        .await
        .unwrap();
    assert_eq!(post.status(), 405);
}

#[tokio::test]
async fn dashboard_refuses_non_loopback_binds() {
    let err = dashboard::bind("0.0.0.0:0".parse().unwrap())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("ssh -L"), "{err}");
    let err = dashboard::bind("10.0.0.1:0".parse().unwrap())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("only binds loopback"), "{err}");
}

#[test]
fn loopback_host_header_check() {
    for host in [
        "localhost",
        "localhost:7300",
        "127.0.0.1",
        "127.0.0.1:7300",
        "127.8.9.1:1",
        "[::1]:7300",
        "LOCALHOST:1",
    ] {
        assert!(dashboard::is_loopback_host(host), "{host}");
    }
    for host in [
        "",
        "example.com",
        "10.0.0.1:7300",
        "localhost.evil.com",
        "127.0.0.1.evil.com:80",
        "[::2]:1",
    ] {
        assert!(!dashboard::is_loopback_host(host), "{host}");
    }
}
