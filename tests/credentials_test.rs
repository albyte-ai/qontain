//! Broker-held credentials: for a host with a configured credential the
//! upstream sees only that credential, whatever the agent sends; hosts
//! without one keep the agent's own headers; and the secret never reaches
//! the agent, the flight recorder, logs, metrics, the usage file, tool
//! backends or channel destinations.

use qontain::network::broker::{AgentPolicy, EgressBroker, Wire, WireKey};
use qontain::runtime::broker_session::agent_policy;
use qontain::spec::AgentSpec;
use qontain::state::events::{EventKind, EventLog};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};

/// Everything any test's broker logs, at every level.
fn captured_logs() -> &'static Mutex<Vec<u8>> {
    static LOGS: OnceLock<Mutex<Vec<u8>>> = OnceLock::new();
    LOGS.get_or_init(|| {
        struct Writer;
        impl std::io::Write for Writer {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                captured_logs().lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(|| Writer)
            .try_init();
        Mutex::new(Vec::new())
    })
}

#[derive(Debug, Clone)]
struct Seen {
    target: String,
    headers: Vec<(String, String)>,
    body: String,
}

type Log = Arc<Mutex<Vec<Seen>>>;

/// A server recording every request (method, path and query, headers,
/// body) and answering with a metered Anthropic response.
async fn recording_server() -> (SocketAddr, Log) {
    let seen: Log = Arc::default();
    let log = seen.clone();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let app = axum::Router::new().fallback(
        move |uri: axum::http::Uri, headers: axum::http::HeaderMap, body: String| {
            let log = log.clone();
            async move {
                log.lock().unwrap().push(Seen {
                    target: uri.to_string(),
                    headers: headers
                        .iter()
                        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
                        .collect(),
                    body,
                });
                (
                    [("content-type", "application/json")],
                    r#"{"model":"claude-haiku-4-5","usage":{"input_tokens":3,"output_tokens":4}}"#,
                )
            }
        },
    );
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (addr, seen)
}

fn set_secret(var: &str, value: &str) {
    // SAFETY: each test uses its own variable name.
    unsafe { std::env::set_var(var, value) };
}

/// A Qontainfile spec granting `outbound` with `credentials` (YAML lines
/// under `credentials:`).
fn spec(outbound: &[&str], credentials: &str) -> AgentSpec {
    let outbound = outbound
        .iter()
        .map(|h| format!("\"{h}\""))
        .collect::<Vec<_>>()
        .join(", ");
    AgentSpec::parse(&format!(
        "name: agent\nversion: \"1\"\nruntime:\n  base: alpine:3.22\nmodel: none\n\
         entrypoint: run.sh\ntools: [search]\npermissions:\n  network:\n    outbound: [{outbound}]\n\
         {credentials}"
    ))
    .unwrap()
}

struct Broker {
    addr: SocketAddr,
    events: std::path::PathBuf,
    usage: std::path::PathBuf,
    metrics: Arc<qontain::network::metrics::BrokerMetrics>,
    _dir: tempfile::TempDir,
}

async fn broker(
    policies: Vec<AgentPolicy>,
    resolve: &[(&str, SocketAddr)],
    configure: impl FnOnce(EgressBroker) -> EgressBroker,
) -> Broker {
    broker_with_wires(policies, resolve, configure, vec![]).await
}

async fn broker_with_wires(
    policies: Vec<AgentPolicy>,
    resolve: &[(&str, SocketAddr)],
    configure: impl FnOnce(EgressBroker) -> EgressBroker,
    wires: Vec<Wire>,
) -> Broker {
    captured_logs();
    let dir = tempfile::tempdir().unwrap();
    let usage = dir.path().join("u.json");
    let events = dir.path().join("run.jsonl");
    let mut b = EgressBroker::new_insecure_for_tests(UsageStore::with_path(usage.clone()).unwrap());
    for (host, addr) in resolve {
        b = b.with_test_resolution(host, *addr);
    }
    let b = configure(b);
    b.attach_event_log(Arc::new(
        EventLog::create_at("run", events.clone()).unwrap(),
    ))
    .await;
    for policy in policies {
        b.try_register(policy).await.unwrap();
    }
    for wire in wires {
        b.try_add_wire(wire).await.unwrap();
    }
    let metrics = b.metrics();
    let (addr, bound) = b.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await.unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });
    Broker {
        addr,
        events,
        usage,
        metrics,
        _dir: dir,
    }
}

fn header<'a>(seen: &'a Seen, name: &str) -> Vec<&'a str> {
    seen.headers
        .iter()
        .filter(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
        .collect()
}

#[tokio::test]
async fn the_upstream_sees_only_the_configured_credential() {
    let secret = "sk-ant-operator-7f3a91";
    set_secret("QONTAIN_IT_CRED_REPLACE", secret);
    let (up, seen) = recording_server().await;
    let host = format!("api.anthropic.com:{}", up.port());
    let mut policy = agent_policy(
        "agent",
        &spec(
            &[&host],
            "    credentials:\n      api.anthropic.com: {header: x-api-key, from_env: QONTAIN_IT_CRED_REPLACE}\n",
        ),
        &[],
    )
    .unwrap();
    policy.source_ips = vec!["127.0.0.1".into()];
    let b = broker(vec![policy], &[("api.anthropic.com", up)], |b| b).await;

    let r = reqwest::Client::new()
        .post(format!(
            "http://{}/egress/{host}/v1/messages?beta=true&key=attacker-q",
            b.addr
        ))
        .header("x-api-key", "sk-attacker-key")
        .header("authorization", "Bearer sk-attacker-bearer")
        .header("api-key", "sk-attacker-azure")
        .header("x-goog-api-key", "sk-attacker-goog")
        .header("content-type", "application/json")
        .body(r#"{"model":"claude-haiku-4-5","max_tokens":5}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let agent_saw = format!("{:?} {}", r.headers().clone(), r.text().await.unwrap());
    assert!(!agent_saw.contains(secret), "the agent received the secret");

    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    let upstream = &seen[0];
    assert_eq!(header(upstream, "x-api-key"), [secret]);
    for name in ["authorization", "api-key", "x-goog-api-key"] {
        assert!(
            header(upstream, name).is_empty(),
            "{name} reached the upstream"
        );
    }
    assert!(
        !format!("{upstream:?}").contains("attacker"),
        "an agent credential reached the upstream: {upstream:?}"
    );
    assert_eq!(upstream.target, "/v1/messages?beta=true");

    let events = EventLog::read_at(&b.events).unwrap();
    assert_eq!(events[0].kind, EventKind::Egress);
    assert_eq!(events[0].detail["credential_injected"], true);
}

#[tokio::test]
async fn bearer_credentials_and_hosts_without_one_pass_through() {
    let secret = "sk-openai-operator-55e1";
    set_secret("QONTAIN_IT_CRED_BEARER", secret);
    let (up, seen) = recording_server().await;
    let openai = format!("api.openai.com:{}", up.port());
    let other = format!("127.0.0.1:{}", up.port());
    let mut with_credential = agent_policy(
        "agent",
        &spec(
            &[&openai, &other],
            "    credentials:\n      api.openai.com: {header: authorization, scheme: Bearer, from_env: QONTAIN_IT_CRED_BEARER}\n",
        ),
        &[],
    )
    .unwrap();
    with_credential.source_ips = vec!["127.0.0.1".into()];
    let b = broker(vec![with_credential], &[("api.openai.com", up)], |b| b).await;
    let client = reqwest::Client::new();
    for target in [&openai, &other] {
        let r = client
            .post(format!(
                "http://{}/egress/{target}/v1/chat/completions",
                b.addr
            ))
            .header("authorization", "Bearer sk-agent-own")
            .body(r#"{"model":"gpt-5","max_tokens":5}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "{target}");
    }
    let seen = seen.lock().unwrap().clone();
    assert_eq!(
        header(&seen[0], "authorization"),
        [format!("Bearer {secret}")]
    );
    // An allowlisted host without a credential: the agent's own header.
    assert_eq!(header(&seen[1], "authorization"), ["Bearer sk-agent-own"]);
    let events = EventLog::read_at(&b.events).unwrap();
    assert_eq!(events[1].detail["credential_injected"], false);
}

#[tokio::test]
async fn an_agent_without_credentials_keeps_its_own_headers() {
    let (up, seen) = recording_server().await;
    let host = format!("api.anthropic.com:{}", up.port());
    let b = broker(
        vec![AgentPolicy {
            agent_name: "plain".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec![host.clone()],
            ..Default::default()
        }],
        &[("api.anthropic.com", up)],
        |b| b,
    )
    .await;
    let r = reqwest::Client::new()
        .post(format!(
            "http://{}/egress/{host}/v1/messages?key=mine",
            b.addr
        ))
        .header("x-api-key", "sk-agent-own")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let seen = seen.lock().unwrap().clone();
    assert_eq!(header(&seen[0], "x-api-key"), ["sk-agent-own"]);
    assert_eq!(seen[0].target, "/v1/messages?key=mine");
}

#[tokio::test]
async fn the_secret_never_reaches_events_logs_metrics_usage_tools_or_channels() {
    let secret = "sk-ant-never-recorded-0c4d2e";
    set_secret("QONTAIN_IT_CRED_RECORDS", secret);
    let (up, _upstream_seen) = recording_server().await;
    let (tool, tool_seen) = recording_server().await;
    let (dest, channel_seen) = recording_server().await;
    let host = format!("api.anthropic.com:{}", up.port());
    // The credential is also configured on a host nothing listens on, so
    // the upstream-failure path is exercised.
    let dead = "dead.example";
    let mut policy = agent_policy(
        "agent",
        &spec(
            &[&host, "dead.example:9"],
            "    credentials:\n      api.anthropic.com: {header: x-api-key, from_env: QONTAIN_IT_CRED_RECORDS}\n      dead.example: {header: authorization, scheme: Bearer, from_env: QONTAIN_IT_CRED_RECORDS}\n",
        ),
        &[],
    )
    .unwrap();
    policy.source_ips = vec!["127.0.0.1".into()];
    assert!(
        !format!("{policy:?}").contains(secret),
        "Debug shows the secret"
    );
    let b = broker_with_wires(
        vec![policy],
        &[
            ("api.anthropic.com", up),
            (dead, SocketAddr::from(([127, 0, 0, 1], 9))),
        ],
        |b| b.with_tool_endpoint("search", &format!("http://{tool}/run")),
        vec![Wire {
            from_agent: "agent".into(),
            channel: "out".into(),
            to_agent: "dest".into(),
            to_addr: dest.to_string(),
            key: WireKey::generate().unwrap(),
            schema: None,
        }],
    )
    .await;
    let client = reqwest::Client::new();
    let _ = client
        .post(format!("http://{}/egress/{host}/v1/messages", b.addr))
        .body(r#"{"model":"claude-haiku-4-5"}"#)
        .send()
        .await
        .unwrap()
        .text()
        .await;
    let failed = client
        .post(format!(
            "http://{}/egress/dead.example:9/v1/messages",
            b.addr
        ))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(failed.status(), 502);
    assert!(!failed.text().await.unwrap().contains(secret));
    let denied = client
        .get(format!("http://{}/egress/elsewhere.example/x", b.addr))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 403);

    // A tool call and a channel message from the same agent.
    let tool_reply = client
        .post(format!("http://{}/tools/search", b.addr))
        .header("content-type", "application/json")
        .body(r#"{"q":"x"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(tool_reply.status(), 200);
    assert!(!tool_reply.text().await.unwrap().contains(secret));
    let sent = client
        .post(format!("http://{}/channels/out", b.addr))
        .body(r#"{"finding":1}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(sent.status(), 200);

    let tool_seen = format!("{:?}", tool_seen.lock().unwrap());
    assert!(
        tool_seen.contains("/run"),
        "the tool was not called: {tool_seen}"
    );
    assert!(
        !tool_seen.contains(secret),
        "a tool backend received the secret"
    );
    let delivered: Vec<String> = channel_seen
        .lock()
        .unwrap()
        .iter()
        .map(|s| s.body.clone())
        .collect();
    assert_eq!(
        delivered,
        [r#"{"finding":1}"#],
        "the channel was not delivered"
    );
    let channel_seen = format!("{:?}", channel_seen.lock().unwrap());
    assert!(
        !channel_seen.contains(secret),
        "a channel destination received the secret"
    );

    UsageStore::with_path(b.usage.clone())
        .unwrap()
        .flush()
        .unwrap();
    for (what, text) in [
        ("events", std::fs::read_to_string(&b.events).unwrap()),
        (
            "usage",
            std::fs::read_to_string(&b.usage).unwrap_or_default(),
        ),
        ("metrics", b.metrics.render_prometheus()),
        (
            "logs",
            String::from_utf8_lossy(&captured_logs().lock().unwrap()).into_owned(),
        ),
    ] {
        assert!(!text.contains(secret), "{what} contain the secret:\n{text}");
    }
    let logs = String::from_utf8_lossy(&captured_logs().lock().unwrap()).into_owned();
    assert!(
        logs.contains("Upstream request failed"),
        "logs were not captured"
    );
}

#[test]
fn a_missing_secret_fails_the_policy_naming_the_variable() {
    let err = agent_policy(
        "agent",
        &spec(
            &["api.anthropic.com"],
            "    credentials:\n      api.anthropic.com: {header: x-api-key, from_env: QONTAIN_IT_CRED_UNSET_9d1}\n",
        ),
        &[],
    )
    .unwrap_err();
    let err = format!("{err:#}");
    assert!(err.contains("agent agent"), "{err}");
    assert!(
        err.contains("QONTAIN_IT_CRED_UNSET_9d1 is not set"),
        "{err}"
    );
}

#[test]
fn a_secret_can_come_from_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("key");
    std::fs::write(&file, "  sk-from-file-81\n").unwrap();
    let policy = agent_policy(
        "agent",
        &spec(
            &["api.anthropic.com"],
            &format!(
                "    credentials:\n      api.anthropic.com: {{header: x-api-key, from_file: {}}}\n",
                file.display()
            ),
        ),
        &[],
    )
    .unwrap();
    assert_eq!(policy.credentials.len(), 1);
    assert_eq!(policy.credentials[0].host(), "api.anthropic.com");
    assert!(!format!("{policy:?}").contains("sk-from-file-81"));
}

#[test]
fn two_credentials_for_one_host_are_refused_at_registration() {
    use qontain::network::broker::Credential;
    let rt = tokio::runtime::Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let b = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    );
    let err = rt
        .block_on(b.try_register(AgentPolicy {
            agent_name: "a".into(),
            source_ips: vec!["10.9.9.9".into()],
            credentials: vec![
                Credential::new("h.example", "x-api-key", "one").unwrap(),
                Credential::new("H.example", "authorization", "two").unwrap(),
            ],
            ..Default::default()
        }))
        .unwrap_err();
    assert!(err.to_string().contains("two credentials"), "{err}");
}

/// qontain's own environment is never inherited by agents: the agent's
/// variables are exactly the invocation's, the spec's and the broker's, so
/// a credential variable reaches the agent only if passed explicitly.
#[test]
fn credential_variables_are_not_passed_to_agents() {
    set_secret("QONTAIN_IT_CRED_ENV", "sk-env-never-inherited");
    let spec = spec(
        &["api.anthropic.com"],
        "    credentials:\n      api.anthropic.com: {header: x-api-key, from_env: QONTAIN_IT_CRED_ENV}\n",
    );
    let env = qontain::runtime::agent_env::agent_env(
        &["MODE=x".to_string()],
        &spec.env,
        Some(qontain::runtime::agent_env::BrokerEnv {
            url: "http://10.0.0.1:9",
            token: None,
        }),
    );
    assert!(
        !env.iter()
            .any(|e| e.starts_with("QONTAIN_IT_CRED_ENV=") || e.contains("sk-env-never-inherited")),
        "{env:?}"
    );
    assert!(env.contains(&"MODE=x".to_string()));
    let env = qontain::runtime::agent_env::with_image_env(vec!["LANG=C".into()], env);
    assert!(!env.iter().any(|e| e.contains("sk-env-never-inherited")));
}

#[test]
fn compose_services_take_credentials_and_unmetered_allowances() {
    use qontain::spec::ComposeSpec;
    let compose = ComposeSpec::parse(
        "agents:\n  a:\n    image: busybox:latest\n    outbound: [api.openai.com]\n    credentials:\n      api.openai.com: {header: authorization, scheme: Bearer, from_env: OPENAI_API_KEY}\n    unmetered: [api.openai.com/v1/batches]\n",
    )
    .unwrap();
    let spec = compose.agents["a"].to_agent_spec("a").unwrap();
    let network = &spec.permissions.network;
    assert_eq!(
        network.credentials["api.openai.com"].from_env.as_deref(),
        Some("OPENAI_API_KEY")
    );
    assert_eq!(network.unmetered, ["api.openai.com/v1/batches"]);

    for (tail, needle) in [
        (
            "    credentials:\n      api.anthropic.com: {header: x-api-key, from_env: K}\n",
            "outbound allowlist",
        ),
        (
            "    credentials:\n      api.openai.com: {header: x-api-key}\n",
            "from_env or from_file",
        ),
        (
            "    unmetered: [api.anthropic.com/v1]\n",
            "outbound allowlist",
        ),
        ("    credential: {}\n", "credential"),
    ] {
        let err = ComposeSpec::parse(&format!(
            "agents:\n  a:\n    image: busybox:latest\n    outbound: [api.openai.com]\n{tail}"
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains(needle), "{tail}: {err}");
    }
}

/// An upstream that reflects the request headers it got in its body.
async fn reflecting_server() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let app = axum::Router::new().fallback(|headers: axum::http::HeaderMap| async move {
        let reflected: Vec<String> = headers
            .iter()
            .map(|(k, v)| format!("{k}={}", v.to_str().unwrap_or("")))
            .collect();
        (
            [("content-type", "application/json")],
            serde_json::json!({"headers": reflected}).to_string(),
        )
    });
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    addr
}

#[tokio::test]
async fn a_reflected_secret_is_redacted_from_the_flight_recorder() {
    let secret = "sk-reflected-secret-6a0f19";
    set_secret("QONTAIN_IT_CRED_REFLECT", secret);
    let up = reflecting_server().await;
    let host = format!("echo.example:{}", up.port());
    let mut policy = agent_policy(
        "agent",
        &spec(
            &[&host],
            "    credentials:\n      echo.example: {header: authorization, scheme: Bearer, from_env: QONTAIN_IT_CRED_REFLECT}\n",
        ),
        &[],
    )
    .unwrap();
    policy.source_ips = vec!["127.0.0.1".into()];
    let b = broker(vec![policy], &[("echo.example", up)], |b| b).await;
    let r = reqwest::get(format!("http://{}/egress/{host}/headers", b.addr))
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let _ = r.text().await.unwrap();
    let events = std::fs::read_to_string(&b.events).unwrap();
    assert!(events.contains("<redacted>"), "{events}");
    assert!(!events.contains(secret), "{events}");
}

#[tokio::test]
async fn a_rotated_key_file_is_used_without_restarting_the_agent() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("key");
    std::fs::write(&file, "sk-before-rotation-1\n").unwrap();
    let (up, seen) = recording_server().await;
    let host = format!("api.anthropic.com:{}", up.port());
    let mut policy = agent_policy(
        "agent",
        &spec(
            &[&host],
            &format!(
                "    credentials:\n      api.anthropic.com: {{header: x-api-key, from_file: {}}}\n",
                file.display()
            ),
        ),
        &[],
    )
    .unwrap();
    policy.source_ips = vec!["127.0.0.1".into()];
    let b = broker(vec![policy], &[("api.anthropic.com", up)], |b| b).await;
    let send = || async {
        let r = reqwest::Client::new()
            .post(format!("http://{}/egress/{host}/v1/messages", b.addr))
            .header("content-type", "application/json")
            .body(r#"{"model":"claude-haiku-4-5","max_tokens":5}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
    };

    send().await;
    let rotated = dir.path().join("key.new");
    std::fs::write(&rotated, "sk-after-rotation-2\n").unwrap();
    std::fs::rename(&rotated, &file).unwrap();
    tokio::time::sleep(
        qontain::network::broker::CREDENTIAL_RELOAD_INTERVAL
            + std::time::Duration::from_millis(100),
    )
    .await;
    send().await;

    let seen = seen.lock().unwrap().clone();
    assert_eq!(header(&seen[0], "x-api-key"), ["sk-before-rotation-1"]);
    assert_eq!(header(&seen[1], "x-api-key"), ["sk-after-rotation-2"]);
}

#[tokio::test]
async fn the_recorder_keeps_what_the_agent_sent_with_keys_and_secrets_removed() {
    let secret = "sk-request-secret-41c2d7";
    set_secret("QONTAIN_IT_CRED_REQUEST", secret);
    let up = reflecting_server().await;
    let host = format!("echo.example:{}", up.port());
    let mut policy = agent_policy(
        "agent",
        &spec(
            &[&host],
            "    credentials:\n      echo.example: {header: x-api-key, from_env: QONTAIN_IT_CRED_REQUEST}\n",
        ),
        &[],
    )
    .unwrap();
    policy.source_ips = vec!["127.0.0.1".into()];
    let b = broker(vec![policy], &[("echo.example", up)], |b| b).await;
    let body = format!(r#"{{"prompt":"hello","leaked":"{secret}"}}"#);
    let r = reqwest::Client::new()
        .post(format!(
            "http://{}/egress/{host}/v1/run?key=agent-key&q=1&api_key=x",
            b.addr
        ))
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let _ = r.text().await.unwrap();
    let events = EventLog::read_at(&b.events).unwrap();
    let d = &events[0].detail;
    assert_eq!(d["query"], "q=1");
    assert_eq!(
        d["request_sha256"],
        qontain::state::events::sha256_hex(body.as_bytes())
    );
    let recorded = d["request_body"].as_str().unwrap();
    assert!(recorded.contains(r#""prompt":"hello""#), "{recorded}");
    assert!(recorded.contains("<redacted>"), "{recorded}");
    assert_eq!(d["request_truncated"], false);
    let raw = std::fs::read_to_string(&b.events).unwrap();
    assert!(!raw.contains(secret), "{raw}");
    assert!(!raw.contains("agent-key"), "{raw}");
}

#[tokio::test]
async fn record_metadata_keeps_hashes_but_no_bodies() {
    let up = reflecting_server().await;
    let host = format!("echo.example:{}", up.port());
    let mut spec = spec(&[&host], "");
    spec.record = qontain::spec::RecordMode::Metadata;
    let mut policy = agent_policy("agent", &spec, &[]).unwrap();
    policy.source_ips = vec!["127.0.0.1".into()];
    let b = broker(vec![policy], &[("echo.example", up)], |b| b).await;
    let r = reqwest::Client::new()
        .post(format!("http://{}/egress/{host}/v1/run?q=2", b.addr))
        .body("private prompt")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let _ = r.text().await.unwrap();
    let events = EventLog::read_at(&b.events).unwrap();
    let d = &events[0].detail;
    assert_eq!(d["query"], "q=2");
    assert_eq!(
        d["request_sha256"],
        qontain::state::events::sha256_hex(b"private prompt")
    );
    for field in ["request_body", "response_body", "request_truncated"] {
        assert!(d.get(field).is_none(), "{field} recorded: {d}");
    }
}
