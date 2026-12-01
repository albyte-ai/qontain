//! A run's broker (`src/runtime/broker_session.rs`): how it binds, whom it
//! lets in, what it records, and the policies it registers. HOME points at
//! a temporary directory for this whole binary; tests that set broker
//! variables hold the environment lock.

#[path = "common/runtime.rs"]
mod runtime_fixtures;

use qontain::network::broker::{AgentPolicy, EgressBroker, ReplayCache, ReplayMode};
use qontain::runtime::broker_session::{self, BrokerSession};
use qontain::spec::ComposeSpec;
use qontain::state::AgentState;
use runtime_fixtures::{DEADLINE, EnvVar, env_lock, isolated_home};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

const TOKEN_ENV: &str = "QONTAIN_BROKER_TOKEN";
const BIND_ENV: &str = "QONTAIN_BROKER_BIND";

/// Hold the environment with the broker variables set as given; they are
/// restored before the lock is released.
async fn broker_env(
    token: Option<&str>,
    bind: Option<&str>,
) -> (EnvVar, EnvVar, tokio::sync::MutexGuard<'static, ()>) {
    isolated_home();
    let lock = env_lock().await;
    (
        EnvVar::set(TOKEN_ENV, token),
        EnvVar::set(BIND_ENV, bind),
        lock,
    )
}

fn compose(yaml: &str) -> ComposeSpec {
    ComposeSpec::parse(yaml).unwrap()
}

async fn status(request: reqwest::RequestBuilder) -> reqwest::StatusCode {
    request.send().await.unwrap().status()
}

#[tokio::test]
async fn a_public_bind_without_a_token_is_refused() {
    let _env = broker_env(None, Some("0.0.0.0")).await;
    let err = format!("{:#}", BrokerSession::start_for_run().await.err().unwrap());
    assert!(err.contains(TOKEN_ENV) && err.contains(BIND_ENV), "{err}");
}

#[tokio::test]
async fn a_bind_address_that_is_not_an_ip_is_refused() {
    let _env = broker_env(None, Some("not-an-ip")).await;
    let err = format!("{:#}", BrokerSession::start_for_run().await.err().unwrap());
    assert!(err.contains("not-an-ip"), "{err}");
}

#[tokio::test]
async fn with_a_token_a_public_bind_is_allowed() {
    let _env = broker_env(Some("s3cret"), Some("0.0.0.0")).await;
    let session = BrokerSession::start_for_run().await.unwrap();
    assert_eq!(session.handle().token.as_deref(), Some("s3cret"));
}

#[tokio::test]
async fn the_broker_refuses_requests_without_its_token() {
    let _env = broker_env(Some("s3cret"), None).await;
    let session = BrokerSession::start_for_run().await.unwrap();
    let handle = session.handle();
    assert_eq!(handle.port, session.port());
    assert_eq!(handle.token.as_deref(), Some("s3cret"));
    let url = format!(
        "http://127.0.0.1:{}/egress/api.anthropic.com/v1/messages",
        session.port()
    );
    let client = reqwest::Client::new();
    assert_eq!(status(client.post(&url)).await, 401);
    assert_eq!(
        status(client.post(&url).header("x-qontain-token", "wrong")).await,
        401
    );
    // Past authentication an unattributed request is refused for another
    // reason.
    let admitted = status(client.post(&url).header("x-qontain-token", "s3cret")).await;
    assert_ne!(admitted, 401);
}

#[tokio::test]
async fn the_session_serves_records_its_run_and_stops_when_dropped() {
    let _env = broker_env(None, None).await;
    let compose = compose(
        "agents:\n  researcher:\n    image: researcher:latest\n    ports: [\"18201:8080\"]\n  \
         coder:\n    image: coder:latest\n    ports: [\"18202:8080\"]\nwires:\n  \
         - from: researcher.findings\n    to: coder\n",
    );
    let events = isolated_home().join(".qontain").join("events");
    let before = std::fs::read_dir(&events).map_or(0, |d| d.count());
    let session = BrokerSession::start(&compose, None).await.unwrap();
    assert_eq!(session.handle().token, None);
    let port = session.port();
    let healthz = format!("http://127.0.0.1:{port}/healthz");
    assert_eq!(reqwest::get(&healthz).await.unwrap().status(), 200);
    assert_eq!(std::fs::read_dir(&events).unwrap().count(), before + 1);
    let key = session.wire_key_env("coder").expect("coder receives wires");
    assert!(key.starts_with("QONTAIN_WIRE_KEY="), "{key}");
    assert_eq!(session.wire_key_env("researcher"), None);

    drop(session);
    let deadline = Instant::now() + DEADLINE;
    while reqwest::get(&healthz).await.is_ok() {
        assert!(Instant::now() < deadline, "still serving");
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn a_compose_cost_ceiling_trips_on_the_runs_agents_spend() {
    let _env = broker_env(None, None).await;
    let compose =
        compose("max_total_cost_usd: 1.0\nagents:\n  ca:\n    image: a\n  cb:\n    image: b\n");
    let session = BrokerSession::start(&compose, None).await.unwrap();
    let breaker = session.broker().breaker();
    let usage = qontain::state::usage::UsageStore::new().unwrap();
    usage.record("ca", 0, 0, 0.6, 0, 0).unwrap();
    usage.record("cb", 0, 0, 0.5, 0, 0).unwrap();
    usage.flush().unwrap();
    let deadline = Instant::now() + broker_session::BREAKER_POLL + DEADLINE;
    while !breaker.load(Ordering::Relaxed) {
        assert!(Instant::now() < deadline, "the ceiling never tripped");
        tokio::time::sleep(broker_session::BREAKER_POLL / 10).await;
    }
}

const UNREADABLE_CREDENTIAL: &str = "agents:\n  keyed:\n    image: k\n    outbound: [api.anthropic.com]\n    \
     credentials:\n      api.anthropic.com: {header: x-api-key, from_file: /nonexistent/qontain-key}\n";

#[tokio::test]
async fn a_missing_secret_fails_the_run_before_anything_starts() {
    let _env = broker_env(None, None).await;
    let err = BrokerSession::start(&compose(UNREADABLE_CREDENTIAL), None)
        .await
        .err()
        .unwrap();
    let err = format!("{err:#}");
    assert!(
        err.contains("agent keyed") && err.contains("/nonexistent/qontain-key"),
        "{err}"
    );
}

#[tokio::test]
async fn a_replay_reads_no_credentials() {
    let _env = broker_env(None, None).await;
    let compose = compose(UNREADABLE_CREDENTIAL);
    let replay = ReplayCache::from_events(&[], ReplayMode::Loose);
    let session = BrokerSession::start(&compose, Some(replay)).await.unwrap();
    let spec = compose.agents["keyed"].to_agent_spec("keyed").unwrap();
    let policy = session.agent_policy("keyed", &spec, &[]).unwrap();
    assert!(policy.credentials.is_empty());
    assert_eq!(policy.allowed_hosts, ["api.anthropic.com"]);
}

#[tokio::test]
async fn a_live_session_reads_an_agents_credentials_for_its_policy() {
    let _env = broker_env(None, None).await;
    let secret = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(secret.path(), "sk-test").unwrap();
    let compose = compose(&format!(
        "agents:\n  keyed:\n    image: k\n    outbound: [api.anthropic.com]\n    credentials:\n      \
         api.anthropic.com: {{header: x-api-key, from_file: {}}}\n",
        secret.path().display()
    ));
    let session = BrokerSession::start(&compose, None).await.unwrap();
    let spec = compose.agents["keyed"].to_agent_spec("keyed").unwrap();
    let _waiting = session.expect_agent();
    let policy = session.agent_policy("keyed", &spec, &[]).unwrap();
    assert_eq!(policy.credentials.len(), 1);
}

#[tokio::test]
async fn agent_policies_register_by_sandbox_address_and_end_the_wait() {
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
    let policy = |name: &str| AgentPolicy {
        agent_name: name.into(),
        allowed_hosts: vec!["api.anthropic.com".into()],
        ..Default::default()
    };
    let state = |ip: Option<&str>| AgentState {
        id: "id".into(),
        name: "solo".into(),
        container_ip: ip.map(String::from),
        ..Default::default()
    };
    let client = reqwest::Client::new();
    let url = format!("http://{addr}/egress/example.com/x");
    let body = || async {
        client
            .post(&url)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
    };

    // No address known: nothing is registered, and the wait still ends with
    // the guard.
    let guard = broker.expect_registration();
    broker_session::register_agent_policy(&broker, Some(state(None)), policy("solo"))
        .await
        .unwrap();
    broker_session::register_agent_policy(&broker, None, policy("solo"))
        .await
        .unwrap();
    drop(guard);
    let started = Instant::now();
    assert!(body().await.contains("unknown source"));
    assert!(started.elapsed() < DEADLINE);

    let guard = broker.expect_registration();
    broker_session::register_agent_policy(&broker, Some(state(Some("127.0.0.1"))), policy("solo"))
        .await
        .unwrap();
    drop(guard);
    assert!(body().await.contains("allowlist"));

    // Another agent claiming the same address is refused, not silently
    // dropped: its requests would be billed to "solo".
    let err = broker_session::register_agent_policy(
        &broker,
        Some(state(Some("127.0.0.1"))),
        policy("other"),
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("127.0.0.1"), "{err:#}");
}

const UNREADABLE_MCP_CREDENTIAL: &str = "agents:\n  keyed:\n    image: k\n    mcp:\n      issues:\n        \
     url: https://mcp.example.com/mcp\n        tools: [search]\n        \
     credential: {header: authorization, from_file: /nonexistent/qontain-mcp-key}\n";

#[tokio::test]
async fn a_missing_mcp_secret_fails_the_run_before_anything_starts() {
    let _env = broker_env(None, None).await;
    let err = BrokerSession::start(&compose(UNREADABLE_MCP_CREDENTIAL), None)
        .await
        .err()
        .unwrap();
    let err = format!("{err:#}");
    assert!(
        err.contains("agent keyed") && err.contains("/nonexistent/qontain-mcp-key"),
        "{err}"
    );
}

#[tokio::test]
async fn a_replay_reads_no_mcp_credentials_and_keeps_the_servers() {
    let _env = broker_env(None, None).await;
    let compose = compose(UNREADABLE_MCP_CREDENTIAL);
    let replay = ReplayCache::from_events(&[], ReplayMode::Loose);
    let session = BrokerSession::start(&compose, Some(replay)).await.unwrap();
    let spec = compose.agents["keyed"].to_agent_spec("keyed").unwrap();
    let policy = session.agent_policy("keyed", &spec, &[]).unwrap();
    let servers: Vec<&str> = policy.mcp.iter().map(|s| s.name()).collect();
    assert_eq!(servers, ["issues"]);
}

#[tokio::test]
async fn a_live_session_reads_an_agents_mcp_credentials_for_its_policy() {
    let _env = broker_env(None, None).await;
    let secret = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(secret.path(), "mcp-token").unwrap();
    let compose = compose(&UNREADABLE_MCP_CREDENTIAL.replace(
        "/nonexistent/qontain-mcp-key",
        &secret.path().display().to_string(),
    ));
    let session = BrokerSession::start(&compose, None).await.unwrap();
    let spec = compose.agents["keyed"].to_agent_spec("keyed").unwrap();
    let policy = session.agent_policy("keyed", &spec, &[]).unwrap();
    assert_eq!(policy.mcp.len(), 1);
    let unreadable = compose.agents["keyed"].to_agent_spec("keyed").unwrap();
    std::fs::remove_file(secret.path()).unwrap();
    let err = format!(
        "{:#}",
        session.agent_policy("keyed", &unreadable, &[]).unwrap_err()
    );
    assert!(err.contains("agent keyed"), "{err}");
}
