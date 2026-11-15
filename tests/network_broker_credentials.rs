//! Broker-held credentials, from the spec that declares them to the request
//! the upstream gets: for a host with a configured credential the upstream
//! sees only that credential, whatever the agent sends; hosts without one
//! keep the agent's own headers; and the secret never reaches the agent,
//! the agent's environment, the flight recorder, logs, metrics, the usage
//! ledger, tool backends or channel destinations.

mod common {
    pub mod network;
    pub mod upstreams;
}

use common::network::{
    AGENT, BrokerFiles, LOOPBACK_IP, RunningBroker, WAIT_DEADLINE, loopback_policy, serve_broker,
    upstream_host,
};
use common::upstreams::{Received, RecordingUpstream, Reply};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use qontain::network::broker::{
    AgentPolicy, CREDENTIAL_RELOAD_INTERVAL, Credential, EgressBroker, Wire, WireKey,
};
use qontain::runtime::broker_session::agent_policy;
use qontain::spec::{AgentSpec, ComposeSpec};
use qontain::state::events::{EventKind, sha256_hex};
use qontain::state::usage::UsageStore;
use rstest::rstest;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

const METERED_REPLY: &str =
    r#"{"model":"claude-haiku-4-5","usage":{"input_tokens":3,"output_tokens":4}}"#;
const METERED_INPUT_TOKENS: u64 = 3;
/// The headers and query parameters an agent authenticates with, as
/// documented in src/network/broker/headers.rs.
const CREDENTIAL_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "proxy-authorization",
];
const CREDENTIAL_PARAMS: &[&str] = &["key", "api_key", "api-key"];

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

/// The policy `spec` resolves to, attributed to loopback.
fn policy(spec: &AgentSpec) -> AgentPolicy {
    let mut policy = agent_policy(AGENT, spec, &[]).unwrap();
    policy.source_ips = vec![LOOPBACK_IP.into()];
    policy
}

/// A broker sending requests for each `(host, upstream)` to that upstream.
async fn start(policy: AgentPolicy, resolve: &[(&str, SocketAddr)]) -> RunningBroker {
    RunningBroker::start(vec![policy], |b| {
        resolve
            .iter()
            .fold(b, |b, (host, addr)| b.with_test_resolution(host, *addr))
    })
    .await
}

fn metered_upstream() -> Reply {
    Reply::json(METERED_REPLY)
}

/// An upstream that reflects the request headers it got in its body.
async fn reflecting_upstream() -> SocketAddr {
    let router = axum::Router::new().fallback(|headers: axum::http::HeaderMap| async move {
        let reflected: Vec<String> = headers
            .iter()
            .map(|(k, v)| format!("{k}={}", v.to_str().unwrap_or("")))
            .collect();
        (
            [("content-type", "application/json")],
            serde_json::json!({"headers": reflected}).to_string(),
        )
    });
    common::network::serve_upstream(router).await
}

/// Everything logged through the subscriber it is the writer of.
#[derive(Clone, Default)]
struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

impl CapturedLogs {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl std::io::Write for CapturedLogs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedLogs {
    type Writer = CapturedLogs;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[tokio::test]
async fn the_upstream_sees_only_the_operator_credential_whatever_the_agent_sends() {
    let secret = "sk-ant-operator-7f3a91";
    set_secret("QONTAIN_IT_CRED_REPLACE", secret);
    let upstream = RecordingUpstream::start(metered_upstream()).await;
    let host = format!("api.anthropic.com:{}", upstream.addr.port());
    let policy = policy(&spec(
        &[&host],
        "    credentials:\n      api.anthropic.com: {header: x-api-key, from_env: QONTAIN_IT_CRED_REPLACE}\n",
    ));
    let broker = start(policy, &[("api.anthropic.com", upstream.addr)]).await;

    let response = reqwest::Client::new()
        .post(broker.egress_url(&host, "v1/messages?beta=true&key=attacker-q"))
        .header("x-api-key", "sk-attacker-key")
        .header("authorization", "Bearer sk-attacker-bearer")
        .header("api-key", "sk-attacker-azure")
        .header("x-goog-api-key", "sk-attacker-goog")
        .header("content-type", "application/json")
        .body(r#"{"model":"claude-haiku-4-5","max_tokens":5}"#)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 200);
    let agent_saw = format!(
        "{:?} {}",
        response.headers().clone(),
        response.text().await.unwrap()
    );
    assert!(!agent_saw.contains(secret), "the agent received the secret");
    let received = upstream.received();
    assert_eq!(received.len(), 1);
    let sent = &received[0];
    assert_eq!(sent.header_values("x-api-key"), [secret]);
    for name in ["authorization", "api-key", "x-goog-api-key"] {
        assert!(
            sent.header_values(name).is_empty(),
            "{name} reached the upstream"
        );
    }
    assert!(
        !format!("{sent:?}").contains("attacker"),
        "an agent credential reached the upstream: {sent:?}"
    );
    assert_eq!(sent.target, "/v1/messages?beta=true");
    let events = broker.events();
    assert_eq!(events[0].kind, EventKind::Egress);
    assert_eq!(events[0].detail["credential_injected"], true);
}

#[tokio::test]
async fn a_bearer_credential_is_set_and_a_host_without_one_keeps_the_agents_header() {
    let secret = "sk-openai-operator-55e1";
    set_secret("QONTAIN_IT_CRED_BEARER", secret);
    let upstream = RecordingUpstream::start(metered_upstream()).await;
    let openai = format!("api.openai.com:{}", upstream.addr.port());
    let without_credential = upstream_host(upstream.addr);
    let policy = policy(&spec(
        &[&openai, &without_credential],
        "    credentials:\n      api.openai.com: {header: authorization, scheme: Bearer, from_env: QONTAIN_IT_CRED_BEARER}\n",
    ));
    let broker = start(policy, &[("api.openai.com", upstream.addr)]).await;
    let client = reqwest::Client::new();

    for target in [&openai, &without_credential] {
        let response = client
            .post(broker.egress_url(target, "v1/chat/completions"))
            .header("authorization", "Bearer sk-agent-own")
            .body(r#"{"model":"gpt-5","max_tokens":5}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "{target}");
    }

    let received = upstream.received();
    assert_eq!(
        received[0].header_values("authorization"),
        [format!("Bearer {secret}")]
    );
    assert_eq!(
        received[1].header_values("authorization"),
        ["Bearer sk-agent-own"]
    );
    let events = broker.events();
    assert_eq!(events[0].detail["credential_injected"], true);
    assert_eq!(events[1].detail["credential_injected"], false);
}

#[rstest]
#[case::encoded_letter("k%65y")]
#[case::encoded_underscore("api%5Fkey")]
#[case::encoded_hyphen("api%2Dkey")]
#[tokio::test]
async fn a_key_parameter_with_a_percent_encoded_name_reaches_neither_the_upstream_nor_the_recorder(
    #[case] name: &str,
) {
    const ATTACKER_KEY: &str = "sk-attacker";
    set_secret("QONTAIN_IT_CRED_ENCODED_PARAM", "sk-operator-encoded-param");
    let upstream = RecordingUpstream::start(metered_upstream()).await;
    let host = format!("api.anthropic.com:{}", upstream.addr.port());
    let policy = policy(&spec(
        &[&host],
        "    credentials:\n      api.anthropic.com: {header: x-api-key, from_env: QONTAIN_IT_CRED_ENCODED_PARAM}\n",
    ));
    let broker = start(policy, &[("api.anthropic.com", upstream.addr)]).await;

    let response = reqwest::Client::new()
        .post(broker.egress_url(
            &host,
            &format!("v1/messages?beta=true&{name}={ATTACKER_KEY}"),
        ))
        .body(r#"{"model":"claude-haiku-4-5","max_tokens":5}"#)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 200);
    let received = upstream.received();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].target, "/v1/messages?beta=true");
    assert!(
        !format!("{:?}", received[0]).contains(ATTACKER_KEY),
        "the agent's key reached the upstream: {:?}",
        received[0]
    );
    let events = broker.events();
    assert_eq!(events[0].detail["query"], "beta=true");
    let raw = std::fs::read_to_string(&broker.files.events_path).unwrap();
    assert!(!raw.contains(ATTACKER_KEY), "{raw}");
}

#[tokio::test]
async fn an_agent_without_credentials_keeps_its_own_headers_and_query() {
    let upstream = RecordingUpstream::start(metered_upstream()).await;
    let host = format!("api.anthropic.com:{}", upstream.addr.port());
    let broker = start(
        loopback_policy("plain", std::slice::from_ref(&host)),
        &[("api.anthropic.com", upstream.addr)],
    )
    .await;

    let response = reqwest::Client::new()
        .post(broker.egress_url(&host, "v1/messages?key=mine"))
        .header("x-api-key", "sk-agent-own")
        .body("{}")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 200);
    let received = upstream.received();
    assert_eq!(received[0].header_values("x-api-key"), ["sk-agent-own"]);
    assert_eq!(received[0].target, "/v1/messages?key=mine");
}

/// Runs on the test's own thread (`current_thread`), so the broker's
/// handlers log through the subscriber set as this thread's default.
#[tokio::test(flavor = "current_thread")]
async fn the_secret_never_reaches_events_logs_metrics_usage_tools_or_channels() {
    let secret = "sk-ant-never-recorded-0c4d2e";
    set_secret("QONTAIN_IT_CRED_RECORDS", secret);
    let logs = CapturedLogs::default();
    let _logging = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(logs.clone())
            .finish(),
    );
    let upstream = RecordingUpstream::start(metered_upstream()).await;
    let tool = RecordingUpstream::start(Reply::json(r#"{"result":"found"}"#)).await;
    let destination = RecordingUpstream::start(Reply::json(r#"{"ack":true}"#)).await;
    let host = format!("api.anthropic.com:{}", upstream.addr.port());
    // The credential is also set for a host nothing listens on, so the
    // upstream-failure path runs with a secret in hand.
    const DEAD_HOST: &str = "dead.example";
    const DEAD_PORT: u16 = 9;
    let policy = policy(&spec(
        &[&host, &format!("{DEAD_HOST}:{DEAD_PORT}")],
        "    credentials:\n      api.anthropic.com: {header: x-api-key, from_env: QONTAIN_IT_CRED_RECORDS}\n      dead.example: {header: authorization, scheme: Bearer, from_env: QONTAIN_IT_CRED_RECORDS}\n",
    ));
    assert!(
        !format!("{policy:?}").contains(secret),
        "Debug shows the secret"
    );
    let files = BrokerFiles::new();
    let broker = files
        .broker()
        .await
        .with_test_resolution("api.anthropic.com", upstream.addr)
        .with_test_resolution(DEAD_HOST, SocketAddr::from(([127, 0, 0, 1], DEAD_PORT)))
        .with_tool_endpoint("search", &format!("http://{}/run", tool.addr));
    broker.try_register(policy).await.unwrap();
    broker
        .try_add_wire(Wire {
            from_agent: AGENT.into(),
            channel: "out".into(),
            to_agent: "dest".into(),
            to_addr: destination.addr.to_string(),
            key: WireKey::generate().unwrap(),
            schema: None,
        })
        .await
        .unwrap();
    let metrics = broker.metrics();
    let broker = RunningBroker {
        addr: serve_broker(broker).await,
        files,
    };
    let client = reqwest::Client::new();

    let forwarded = client
        .post(broker.egress_url(&host, "v1/messages"))
        .body(r#"{"model":"claude-haiku-4-5"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(forwarded.status(), 200);
    assert!(!forwarded.text().await.unwrap().contains(secret));
    let failed = client
        .post(broker.egress_url(&format!("{DEAD_HOST}:{DEAD_PORT}"), "v1/messages"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(failed.status(), 502);
    assert!(!failed.text().await.unwrap().contains(secret));
    let denied = client
        .get(broker.egress_url("elsewhere.example", "x"))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 403);
    let tool_reply = client
        .post(broker.url("/tools/search"))
        .header("content-type", "application/json")
        .body(r#"{"q":"x"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(tool_reply.status(), 200);
    assert!(!tool_reply.text().await.unwrap().contains(secret));
    let sent = client
        .post(broker.url("/channels/out"))
        .body(r#"{"finding":1}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(sent.status(), 200);

    let tool_calls = tool.received();
    assert_eq!(tool_calls.len(), 1, "the tool was not called");
    assert_eq!(tool_calls[0].target, "/run");
    assert!(
        !format!("{tool_calls:?}").contains(secret),
        "a tool backend received the secret"
    );
    let deliveries = destination.received();
    let delivered: Vec<String> = deliveries.iter().map(Received::body_text).collect();
    assert_eq!(
        delivered,
        [r#"{"finding":1}"#],
        "the channel was not delivered"
    );
    assert!(
        !format!("{deliveries:?}").contains(secret),
        "a channel destination received the secret"
    );
    assert_eq!(
        broker.usage(AGENT).prompt_tokens,
        METERED_INPUT_TOKENS,
        "the ledger was not written"
    );
    let logged = logs.text();
    assert!(
        logged.contains("Upstream request failed"),
        "logs were not captured"
    );
    for (what, text) in [
        (
            "events",
            std::fs::read_to_string(&broker.files.events_path).unwrap(),
        ),
        (
            "usage",
            std::fs::read_to_string(&broker.files.usage_path).unwrap(),
        ),
        ("metrics", metrics.render_prometheus()),
        ("logs", logged),
    ] {
        assert!(!text.contains(secret), "{what} contain the secret:\n{text}");
    }
}

#[test]
fn a_missing_secret_fails_the_policy_naming_the_agent_and_the_variable() {
    let err = agent_policy(
        AGENT,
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
fn a_secret_can_come_from_a_file_and_stays_out_of_debug_output() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("key");
    std::fs::write(&file, "  sk-from-file-81\n").unwrap();

    let policy = agent_policy(
        AGENT,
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

#[tokio::test]
async fn two_credentials_for_one_host_are_refused_at_registration() {
    let files = BrokerFiles::new();
    let broker: EgressBroker = files.broker().await;

    let err = broker
        .try_register(AgentPolicy {
            agent_name: AGENT.into(),
            source_ips: vec!["10.9.9.9".into()],
            credentials: vec![
                Credential::new("h.example", "x-api-key", "one").unwrap(),
                Credential::new("H.example", "authorization", "two").unwrap(),
            ],
            ..Default::default()
        })
        .await
        .unwrap_err();

    assert!(err.to_string().contains("two credentials"), "{err}");
}

/// qontain's own environment is never inherited by agents: the agent's
/// variables are exactly the invocation's, the spec's and the broker's, so
/// a credential variable reaches the agent only if passed explicitly.
#[test]
fn credential_variables_are_not_passed_to_agents() {
    use qontain::runtime::agent_env::{BrokerEnv, agent_env, with_image_env};
    set_secret("QONTAIN_IT_CRED_ENV", "sk-env-never-inherited");
    let spec = spec(
        &["api.anthropic.com"],
        "    credentials:\n      api.anthropic.com: {header: x-api-key, from_env: QONTAIN_IT_CRED_ENV}\n",
    );

    let env = agent_env(
        &["MODE=x".to_string()],
        &spec.env,
        Some(BrokerEnv {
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
    let env = with_image_env(vec!["LANG=C".into()], env);
    assert!(!env.iter().any(|e| e.contains("sk-env-never-inherited")));
}

const COMPOSE_SERVICE: &str =
    "agents:\n  a:\n    image: busybox:latest\n    outbound: [api.openai.com]\n";

#[test]
fn a_compose_service_takes_credentials_and_unmetered_allowances() {
    let compose = ComposeSpec::parse(&format!(
        "{COMPOSE_SERVICE}    credentials:\n      api.openai.com: {{header: authorization, scheme: Bearer, from_env: OPENAI_API_KEY}}\n    unmetered: [api.openai.com/v1/batches]\n",
    ))
    .unwrap();

    let spec = compose.agents["a"].to_agent_spec("a").unwrap();
    let network = &spec.permissions.network;
    assert_eq!(
        network.credentials["api.openai.com"].from_env.as_deref(),
        Some("OPENAI_API_KEY")
    );
    assert_eq!(network.unmetered, ["api.openai.com/v1/batches"]);
}

#[rstest]
#[case::credential_for_a_host_not_allowed(
    "    credentials:\n      api.anthropic.com: {header: x-api-key, from_env: K}\n",
    "outbound allowlist"
)]
#[case::credential_without_a_source(
    "    credentials:\n      api.openai.com: {header: x-api-key}\n",
    "from_env or from_file"
)]
#[case::unmetered_host_not_allowed("    unmetered: [api.anthropic.com/v1]\n", "outbound allowlist")]
#[case::misspelled_key("    credential: {}\n", "credential")]
fn a_compose_service_with_an_invalid_credential_or_allowance_is_refused(
    #[case] tail: &str,
    #[case] error_mentions: &str,
) {
    let err = ComposeSpec::parse(&format!("{COMPOSE_SERVICE}{tail}"))
        .unwrap_err()
        .to_string();

    assert!(err.contains(error_mentions), "{err}");
}

#[tokio::test]
async fn a_reflected_secret_is_redacted_from_the_flight_recorder() {
    let secret = "sk-reflected-secret-6a0f19";
    set_secret("QONTAIN_IT_CRED_REFLECT", secret);
    let upstream = reflecting_upstream().await;
    let host = format!("echo.example:{}", upstream.port());
    let policy = policy(&spec(
        &[&host],
        "    credentials:\n      echo.example: {header: authorization, scheme: Bearer, from_env: QONTAIN_IT_CRED_REFLECT}\n",
    ));
    let broker = start(policy, &[("echo.example", upstream)]).await;

    let response = reqwest::get(broker.egress_url(&host, "headers"))
        .await
        .unwrap();

    assert_eq!(response.status(), 200);
    let _ = response.text().await.unwrap();
    let recorded = std::fs::read_to_string(&broker.files.events_path).unwrap();
    assert!(recorded.contains("<redacted>"), "{recorded}");
    assert!(!recorded.contains(secret), "{recorded}");
}

#[tokio::test]
async fn a_rotated_key_file_is_used_without_restarting_the_agent() {
    const BEFORE: &str = "sk-before-rotation-1";
    const AFTER: &str = "sk-after-rotation-2";
    const RESEND_EVERY: std::time::Duration = std::time::Duration::from_millis(50);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("key");
    std::fs::write(&file, format!("{BEFORE}\n")).unwrap();
    let upstream = RecordingUpstream::start(metered_upstream()).await;
    let host = format!("api.anthropic.com:{}", upstream.addr.port());
    let policy = policy(&spec(
        &[&host],
        &format!(
            "    credentials:\n      api.anthropic.com: {{header: x-api-key, from_file: {}}}\n",
            file.display()
        ),
    ));
    let broker = start(policy, &[("api.anthropic.com", upstream.addr)]).await;
    let send = || async {
        let response = reqwest::Client::new()
            .post(broker.egress_url(&host, "v1/messages"))
            .header("content-type", "application/json")
            .body(r#"{"model":"claude-haiku-4-5","max_tokens":5}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
    };
    let keys_sent = || -> Vec<String> {
        upstream
            .received()
            .iter()
            .map(|r| r.header_values("x-api-key").concat())
            .collect()
    };

    send().await;
    let rotated = dir.path().join("key.new");
    std::fs::write(&rotated, format!("{AFTER}\n")).unwrap();
    std::fs::rename(&rotated, &file).unwrap();
    let deadline = tokio::time::Instant::now() + CREDENTIAL_RELOAD_INTERVAL + WAIT_DEADLINE;
    while keys_sent().last().map(String::as_str) != Some(AFTER) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the rotated key was never used: {:?}",
            keys_sent()
        );
        tokio::time::sleep(RESEND_EVERY).await;
        send().await;
    }

    let keys = keys_sent();
    assert_eq!(keys[0], BEFORE);
    let switched = keys.iter().position(|k| k == AFTER).unwrap();
    assert!(
        keys[..switched].iter().all(|k| k == BEFORE) && keys[switched..].iter().all(|k| k == AFTER),
        "{keys:?}"
    );
}

#[tokio::test]
async fn the_recorder_keeps_what_the_agent_sent_with_keys_and_secrets_removed() {
    let secret = "sk-request-secret-41c2d7";
    set_secret("QONTAIN_IT_CRED_REQUEST", secret);
    let upstream = reflecting_upstream().await;
    let host = format!("echo.example:{}", upstream.port());
    let policy = policy(&spec(
        &[&host],
        "    credentials:\n      echo.example: {header: x-api-key, from_env: QONTAIN_IT_CRED_REQUEST}\n",
    ));
    let broker = start(policy, &[("echo.example", upstream)]).await;
    let body = format!(r#"{{"prompt":"hello","leaked":"{secret}"}}"#);

    let response = reqwest::Client::new()
        .post(broker.egress_url(&host, "v1/run?key=agent-key&q=1&api_key=x"))
        .body(body.clone())
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 200);
    let _ = response.text().await.unwrap();
    let events = broker.events();
    let detail = &events[0].detail;
    assert_eq!(detail["query"], "q=1");
    assert_eq!(detail["request_sha256"], sha256_hex(body.as_bytes()));
    let recorded = detail["request_body"].as_str().unwrap();
    assert!(recorded.contains(r#""prompt":"hello""#), "{recorded}");
    assert!(recorded.contains("<redacted>"), "{recorded}");
    assert_eq!(detail["request_truncated"], false);
    let raw = std::fs::read_to_string(&broker.files.events_path).unwrap();
    assert!(!raw.contains(secret), "{raw}");
    assert!(!raw.contains("agent-key"), "{raw}");
}

#[derive(Debug, Clone)]
struct Case {
    /// The header the operator's credential goes in.
    credential_header: String,
    /// (name, value): agent credentials, carrying "attacker-<n>" values,
    /// and unrelated `x-test-*` headers.
    headers: Vec<(String, String)>,
    params: Vec<(String, String)>,
}

fn random_case(name: String) -> impl Strategy<Value = String> {
    prop::collection::vec(any::<bool>(), name.len()).prop_map(move |upper| {
        name.chars()
            .zip(upper)
            .map(|(c, u)| if u { c.to_ascii_uppercase() } else { c })
            .collect()
    })
}

fn case() -> impl Strategy<Value = Case> {
    let credential_header = prop_oneof![
        Just("x-api-key".to_string()),
        Just("authorization".to_string()),
        Just("x-goog-api-key".to_string()),
        Just("api-key".to_string()),
        Just("x-custom-key".to_string()),
    ];
    credential_header.prop_flat_map(|credential_header| {
        let mut names: Vec<String> = CREDENTIAL_HEADERS.iter().map(|h| h.to_string()).collect();
        names.push(credential_header.clone());
        let agent_header = prop::sample::select(names).prop_flat_map(random_case);
        let header = prop_oneof![
            3 => (agent_header, 0u32..1000).prop_map(|(n, i)| (n, format!("Bearer attacker-{i}"))),
            2 => ("x-test-[a-z]{1,8}", "[a-zA-Z0-9 ]{0,16}"),
        ];
        let param = prop_oneof![
            3 => (prop::sample::select(CREDENTIAL_PARAMS).prop_flat_map(|n| random_case(n.to_string())), 0u32..1000)
                .prop_map(|(n, i)| (n, format!("attacker-{i}"))),
            2 => ("p[a-z]{0,6}", "[a-z0-9]{0,8}"),
        ];
        (
            prop::collection::vec(header, 0..8),
            prop::collection::vec(param, 0..6),
        )
            .prop_map(move |(headers, params)| Case {
                credential_header: credential_header.clone(),
                headers,
                params,
            })
    })
}

/// For generated header sets and query strings, the upstream sees the
/// operator's credential and nothing the agent could authenticate with:
/// none of the agent credential headers, no `key`/`api_key`/`api-key`
/// query parameter, and no attacker value anywhere. Unrelated headers and
/// parameters still pass. PROPTEST_CASES raises the number of cases.
#[test]
fn no_agent_credential_reaches_an_upstream_the_broker_holds_one_for() {
    const HOST: &str = "llm.example.test";
    const OPERATOR: &str = "sk-operator-0000";
    const DEFAULT_CASES: u32 = 128;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let upstream = rt.block_on(RecordingUpstream::start(Reply::json("{}")));
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_CASES);
    let mut runner = TestRunner::new(Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    });
    runner
        .run(&case(), |case| {
            rt.block_on(async {
                let ledger = tempfile::tempdir().unwrap();
                let broker = EgressBroker::new_insecure_for_tests(
                    UsageStore::with_path(ledger.path().join("usage.json")).unwrap(),
                )
                .with_test_resolution(HOST, upstream.addr);
                let credential_value = if case.credential_header == "authorization" {
                    format!("Bearer {OPERATOR}")
                } else {
                    OPERATOR.to_string()
                };
                let target = format!("{HOST}:{}", upstream.addr.port());
                let mut policy = loopback_policy(AGENT, std::slice::from_ref(&target));
                policy.credentials = vec![
                    Credential::new(HOST, &case.credential_header, &credential_value).unwrap(),
                ];
                broker.try_register(policy).await.unwrap();
                let (addr, bound) = broker
                    .bind(common::network::LOOPBACK_ANY_PORT)
                    .await
                    .unwrap();
                let server = tokio::spawn(bound.serve());

                let query: Vec<String> = case
                    .params
                    .iter()
                    .map(|(n, v)| format!("{n}={v}"))
                    .collect();
                let mut url = format!("http://{addr}/egress/{target}/v1/x");
                if !query.is_empty() {
                    url = format!("{url}?{}", query.join("&"));
                }
                let mut request = reqwest::Client::new().post(&url).body("{}");
                for (name, value) in &case.headers {
                    request = request.header(name.as_str(), value.as_str());
                }
                let hits_before = upstream.hits();
                let status = request.send().await.unwrap().status();
                server.abort();
                prop_assert_eq!(status.as_u16(), 200);

                let received = upstream.received();
                prop_assert_eq!(received.len(), hits_before + 1);
                let sent = received.last().unwrap();
                let headers: Vec<(&str, &str)> = sent
                    .headers
                    .iter()
                    .map(|(n, v)| (n.as_str(), v.to_str().unwrap_or_default()))
                    .collect();
                for (name, value) in &headers {
                    prop_assert!(
                        !value.contains("attacker"),
                        "{name}: {value} reached upstream"
                    );
                    if CREDENTIAL_HEADERS.contains(name) || *name == case.credential_header {
                        prop_assert_eq!(*name, case.credential_header.as_str());
                        prop_assert_eq!(*value, credential_value.as_str());
                    }
                }
                prop_assert_eq!(sent.header_values(&case.credential_header).len(), 1);
                for (name, value) in case
                    .headers
                    .iter()
                    .filter(|(n, _)| n.starts_with("x-test-"))
                {
                    prop_assert!(
                        headers.iter().any(|(n, v)| n == name && *v == value.trim()),
                        "{name} was dropped"
                    );
                }
                let sent_params: Vec<(String, String)> = sent
                    .target
                    .split_once('?')
                    .map(|(_, q)| q)
                    .unwrap_or_default()
                    .split('&')
                    .filter(|p| !p.is_empty())
                    .map(|p| {
                        let (n, v) = p.split_once('=').unwrap_or((p, ""));
                        (n.to_string(), v.to_string())
                    })
                    .collect();
                for (name, value) in &sent_params {
                    prop_assert!(
                        !CREDENTIAL_PARAMS
                            .iter()
                            .any(|p| name.eq_ignore_ascii_case(p)),
                        "query parameter {name} reached upstream"
                    );
                    prop_assert!(!value.contains("attacker"));
                }
                let kept = case
                    .params
                    .iter()
                    .filter(|(n, _)| !CREDENTIAL_PARAMS.iter().any(|p| n.eq_ignore_ascii_case(p)))
                    .count();
                prop_assert_eq!(sent_params.len(), kept);
                Ok(())
            })
        })
        .unwrap();
}
