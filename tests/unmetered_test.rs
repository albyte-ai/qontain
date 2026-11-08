//! Budgets cannot be bypassed through endpoints the broker does not meter:
//! batch APIs and unknown paths on known provider hosts are refused under a
//! token or cost budget unless explicitly allowed; providers that name the
//! model in the URL (Bedrock, Gemini, Azure) are metered, and charged the
//! estimate when their response reports no usage; in-flight requests are
//! capped; and a long stream keeps its reservation.

use qontain::network::broker::{AgentPolicy, EgressBroker};
use qontain::spec::Budget;
use qontain::state::events::{EventKind, EventLog, Outcome};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const ANTHROPIC: &str = "api.anthropic.com";
const OPENAI: &str = "api.openai.com";
const BEDROCK: &str = "bedrock-runtime.us-east-1.amazonaws.com";
const GEMINI: &str = "generativelanguage.googleapis.com";
const AZURE: &str = "my-resource.openai.azure.com";
const PROVIDERS: [&str; 5] = [ANTHROPIC, OPENAI, BEDROCK, GEMINI, AZURE];

/// What the upstream answers for a path: (content type, body chunks, delay
/// between chunks).
type Answer = (&'static str, Vec<String>, Duration);

#[derive(Clone)]
struct Upstream {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    paths: Arc<Mutex<Vec<String>>>,
}

async fn upstream(answer: fn(&str) -> Answer) -> Upstream {
    let hits = Arc::new(AtomicUsize::new(0));
    let paths: Arc<Mutex<Vec<String>>> = Arc::default();
    let (h, p) = (hits.clone(), paths.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
        let (h, p) = (h.clone(), p.clone());
        async move {
            h.fetch_add(1, Ordering::SeqCst);
            p.lock().unwrap().push(uri.path().to_string());
            let (content_type, chunks, delay) = answer(uri.path());
            let stream = futures_util::stream::unfold(
                (chunks.into_iter(), true),
                move |(mut rest, first)| async move {
                    let chunk = rest.next()?;
                    if !first {
                        tokio::time::sleep(delay).await;
                    }
                    Some((Ok::<_, std::io::Error>(chunk), (rest, false)))
                },
            );
            (
                [("content-type", content_type)],
                axum::body::Body::from_stream(stream),
            )
        }
    });
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    Upstream { addr, hits, paths }
}

fn json(body: &str) -> Answer {
    ("application/json", vec![body.to_string()], Duration::ZERO)
}

/// Answers per path: usage where the provider reports it, none where it
/// does not.
fn provider_answers(path: &str) -> Answer {
    match path {
        p if p.ends_with(":generateContent") => json(
            r#"{"candidates":[],"usageMetadata":{"promptTokenCount":1000,"candidatesTokenCount":200},"modelVersion":"gemini-2.5-flash"}"#,
        ),
        p if p.ends_with("/converse") => json(
            r#"{"output":{"message":{}},"usage":{"inputTokens":100,"outputTokens":50,"totalTokens":150}}"#,
        ),
        // InvokeModel's streaming reply is a binary event stream with the
        // usage inside base64: nothing the broker can read.
        p if p.ends_with("/invoke-with-response-stream") => (
            "application/vnd.amazon.eventstream",
            vec!["\u{0}\u{0}binary-frame{\"bytes\":\"eyJ0eXBlIjoibWVzc2FnZV9zdGFydCJ9\"}".into()],
            Duration::ZERO,
        ),
        p if p.contains("/openai/deployments/") && p.contains("unmetered") => {
            json(r#"{"choices":[]}"#)
        }
        p if p.contains("/openai/deployments/") => json(
            r#"{"model":"gpt-4o-mini","choices":[],"usage":{"prompt_tokens":40,"completion_tokens":10}}"#,
        ),
        "/v1/messages" => {
            json(r#"{"model":"claude-haiku-4-5","usage":{"input_tokens":10,"output_tokens":10}}"#)
        }
        _ => json(r#"{"id":"batch_1"}"#),
    }
}

struct Broker {
    addr: SocketAddr,
    usage_path: std::path::PathBuf,
    events: std::path::PathBuf,
    up: Upstream,
    _dir: tempfile::TempDir,
}

impl Broker {
    fn url(&self, host: &str, path: &str) -> String {
        format!(
            "http://{}/egress/{host}:{}/{path}",
            self.addr,
            self.up.addr.port()
        )
    }

    async fn post(&self, host: &str, path: &str, body: &str) -> (u16, String) {
        let r = reqwest::Client::new()
            .post(self.url(host, path))
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        (status, r.text().await.unwrap())
    }

    fn usage(&self) -> qontain::state::usage::AgentUsage {
        UsageStore::with_path(self.usage_path.clone())
            .unwrap()
            .get("agent")
            .unwrap()
    }

    fn events(&self) -> Vec<qontain::state::events::Event> {
        EventLog::read_at(&self.events).unwrap()
    }
}

fn budget(yaml: &str) -> Option<Budget> {
    let b: Budget = serde_yaml::from_str(yaml).unwrap();
    b.validate().unwrap();
    Some(b)
}

async fn start(
    budget: Option<Budget>,
    unmetered: &[&str],
    answer: fn(&str) -> Answer,
    ttl: Option<Duration>,
) -> Broker {
    let dir = tempfile::tempdir().unwrap();
    let usage_path = dir.path().join("u.json");
    let events = dir.path().join("run.jsonl");
    let up = upstream(answer).await;
    let mut usage = UsageStore::with_path(usage_path.clone()).unwrap();
    if let Some(ttl) = ttl {
        usage = usage.with_reservation_ttl(ttl);
    }
    let mut b = EgressBroker::new_insecure_for_tests(usage);
    for host in PROVIDERS {
        b = b.with_test_resolution(host, up.addr);
    }
    b.attach_event_log(Arc::new(
        EventLog::create_at("run", events.clone()).unwrap(),
    ))
    .await;
    let port = up.addr.port();
    b.try_register(AgentPolicy {
        agent_name: "agent".into(),
        source_ips: vec!["127.0.0.1".into()],
        allowed_hosts: PROVIDERS.iter().map(|h| format!("{h}:{port}")).collect(),
        budget,
        unmetered: unmetered.iter().map(|u| u.to_string()).collect(),
        ..Default::default()
    })
    .await
    .unwrap();
    let (addr, bound) = b.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await.unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });
    Broker {
        addr,
        usage_path,
        events,
        up,
        _dir: dir,
    }
}

const COST_BUDGET: &str = "max_cost_usd: 100";

fn assert_unmetered_denial(b: &Broker, status: u16, body: &str) {
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("unmetered endpoint under a budget"), "{body}");
    let denied = b.events().into_iter().last().unwrap();
    assert_eq!(denied.kind, EventKind::EgressDenied);
    assert_eq!(denied.outcome(), Some(Outcome::DeniedBudget));
    assert_eq!(denied.detail["reason"], "unmetered_endpoint");
}

#[tokio::test]
async fn message_batches_are_denied_under_a_budget() {
    let b = start(budget(COST_BUDGET), &[], provider_answers, None).await;
    let (status, body) = b
        .post(
            ANTHROPIC,
            "v1/messages/batches",
            r#"{"requests":[{"custom_id":"1","params":{"model":"claude-opus-4-1","max_tokens":100000,"messages":[]}}]}"#,
        )
        .await;
    assert_unmetered_denial(&b, status, &body);
    assert!(body.contains("permissions.network.unmetered"), "{body}");
    assert_eq!(
        b.up.hits.load(Ordering::SeqCst),
        0,
        "the batch reached the upstream"
    );
}

#[tokio::test]
async fn openai_batches_files_and_unknown_provider_paths_are_denied_under_a_budget() {
    let b = start(budget("max_tokens: 1000000"), &[], provider_answers, None).await;
    for (host, path) in [
        (OPENAI, "v1/batches"),
        (OPENAI, "v1/files"),
        (OPENAI, "v1/images/generations"),
        (GEMINI, "v1beta/models/gemini-2.5-pro:batchGenerateContent"),
        (BEDROCK, "async-invoke"),
        (AZURE, "openai/batches"),
    ] {
        let (status, body) = b.post(host, path, "{}").await;
        assert_unmetered_denial(&b, status, &body);
    }
    assert_eq!(b.up.hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn without_a_spend_budget_unmetered_endpoints_pass_as_before() {
    for budget in [None, budget("max_tool_calls: 3")] {
        let b = start(budget, &[], provider_answers, None).await;
        let (status, body) = b.post(ANTHROPIC, "v1/messages/batches", "{}").await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(b.usage().total_tokens(), 0);
    }
}

#[tokio::test]
async fn an_explicit_unmetered_allowance_lets_exactly_that_prefix_through() {
    let b = start(
        budget(COST_BUDGET),
        &["api.anthropic.com/v1/messages/batches"],
        provider_answers,
        None,
    )
    .await;
    let (status, body) = b.post(ANTHROPIC, "v1/messages/batches", "{}").await;
    assert_eq!(status, 200, "{body}");
    let (status, _) = b
        .post(ANTHROPIC, "v1/messages/batches/msgbatch_1/cancel", "{}")
        .await;
    assert_eq!(status, 200);
    let (status, body) = b.post(ANTHROPIC, "v1/messages/batchesX", "{}").await;
    assert_unmetered_denial(&b, status, &body);
    let (status, body) = b.post(OPENAI, "v1/batches", "{}").await;
    assert_unmetered_denial(&b, status, &body);
    // Allowed and unmetered: nothing to charge.
    assert_eq!(b.usage().cost_usd, 0.0);
}

#[tokio::test]
async fn known_free_endpoints_pass_without_reserving_budget() {
    // A budget whose remaining room is smaller than any generation estimate.
    let b = start(budget("max_tokens: 10"), &[], provider_answers, None).await;
    let (status, body) = b
        .post(
            ANTHROPIC,
            "v1/messages/count_tokens",
            r#"{"model":"claude-opus-4-1"}"#,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let r = reqwest::get(b.url(OPENAI, "v1/models")).await.unwrap();
    assert_eq!(r.status(), 200);
    let (status, _) = b
        .post(GEMINI, "v1beta/models/gemini-2.5-pro:countTokens", "{}")
        .await;
    assert_eq!(status, 200);
    assert_eq!(b.usage().total_tokens(), 0);
}

#[tokio::test]
async fn bedrock_is_metered_with_the_model_from_the_url() {
    let b = start(budget(COST_BUDGET), &[], provider_answers, None).await;
    let (status, body) = b
        .post(
            BEDROCK,
            "model/us.anthropic.claude-haiku-4-5-20251001-v1:0/converse",
            r#"{"messages":[],"inferenceConfig":{"maxTokens":64}}"#,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let usage = b.usage();
    assert_eq!(usage.total_tokens(), 150);
    // Priced as claude-haiku-4-5, named only in the URL.
    assert!((usage.cost_usd - (100.0 * 1.0 + 50.0 * 5.0) / 1e6).abs() < 1e-12);
    let event = b.events().into_iter().last().unwrap();
    assert_eq!(event.detail["metering"], "metered");
    assert_eq!(event.detail["provider"], "bedrock");
}

#[tokio::test]
async fn a_metered_endpoint_without_readable_usage_is_charged_its_estimate() {
    let b = start(budget(COST_BUDGET), &[], provider_answers, None).await;
    let body = r#"{"messages":[],"max_tokens":300}"#;
    let (status, _) = b
        .post(
            BEDROCK,
            "model/anthropic.claude-haiku-4-5-20251001-v1:0/invoke-with-response-stream",
            body,
        )
        .await;
    assert_eq!(status, 200);
    let usage = b.usage();
    let input = body.len() as u64 / 4;
    assert_eq!(usage.total_tokens(), input + 300);
    assert!((usage.cost_usd - (input as f64 * 1.0 + 300.0 * 5.0) / 1e6).abs() < 1e-12);
    let event = b.events().into_iter().last().unwrap();
    assert_eq!(event.detail["metering"], "failed");

    // Azure names the deployment, not the model, and this reply has no
    // usage: the estimate is charged at the highest known rate.
    let before = b.usage().total_tokens();
    let (status, _) = b
        .post(
            AZURE,
            "openai/deployments/unmetered-dep/chat/completions",
            "{}",
        )
        .await;
    assert_eq!(status, 200);
    // A 2-byte body estimates 0 input tokens, plus the default 4096 output.
    assert_eq!(b.usage().total_tokens() - before, 4096);
}

#[tokio::test]
async fn gemini_and_azure_usage_is_metered() {
    let b = start(budget(COST_BUDGET), &[], provider_answers, None).await;
    let (status, body) = b
        .post(
            GEMINI,
            "v1beta/models/gemini-2.5-flash:generateContent",
            r#"{"contents":[],"generationConfig":{"maxOutputTokens":256}}"#,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let usage = b.usage();
    assert_eq!(usage.total_tokens(), 1200);
    assert!((usage.cost_usd - (1000.0 * 0.30 + 200.0 * 2.50) / 1e6).abs() < 1e-12);

    let (status, _) = b
        .post(
            AZURE,
            "openai/deployments/prod-4o/chat/completions",
            r#"{"messages":[]}"#,
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(b.usage().total_tokens(), 1250);
    assert!(
        b.up.paths
            .lock()
            .unwrap()
            .contains(&"/openai/deployments/prod-4o/chat/completions".to_string())
    );
}

fn slow_answers(path: &str) -> Answer {
    match path {
        "/v1/messages" => (
            "text/event-stream",
            vec![
                "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-haiku-4-5\",\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n".into(),
                "event: ping\ndata: {\"type\":\"ping\"}\n\n".into(),
                "event: ping\ndata: {\"type\":\"ping\"}\n\n".into(),
                "event: ping\ndata: {\"type\":\"ping\"}\n\n".into(),
                "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":10}}\n\n".into(),
            ],
            Duration::from_millis(300),
        ),
        _ => json("{}"),
    }
}

#[tokio::test]
async fn in_flight_requests_are_capped_per_agent() {
    let b = Arc::new(
        start(
            budget("max_cost_usd: 100\nmax_concurrent_requests: 2"),
            &[],
            slow_answers,
            None,
        )
        .await,
    );
    let body = r#"{"model":"claude-haiku-4-5","max_tokens":10}"#;
    let running: Vec<_> = (0..2)
        .map(|_| {
            let b = b.clone();
            tokio::spawn(async move { b.post(ANTHROPIC, "v1/messages", body).await })
        })
        .collect();
    while b.up.hits.load(Ordering::SeqCst) < 2 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (status, text) = b.post(ANTHROPIC, "v1/messages", body).await;
    assert_eq!(status, 429, "{text}");
    assert!(text.contains("max_concurrent_requests"), "{text}");
    let denied = b.events().into_iter().last().unwrap();
    assert_eq!(denied.detail["reason"], "concurrency_limit");
    assert_eq!(b.up.hits.load(Ordering::SeqCst), 2);

    for r in running {
        assert_eq!(r.await.unwrap().0, 200);
    }
    let (status, _) = b.post(ANTHROPIC, "v1/messages", body).await;
    assert_eq!(status, 200, "a finished request must free its slot");
}

#[tokio::test]
async fn a_streaming_response_keeps_its_reservation_past_the_ttl() {
    // The stream lasts ~1.2s; the reservation TTL is 300ms.
    let b = Arc::new(
        start(
            budget("max_tokens: 6000"),
            &[],
            slow_answers,
            Some(Duration::from_millis(300)),
        )
        .await,
    );
    let body = r#"{"model":"claude-haiku-4-5","max_tokens":4000}"#;
    let first = {
        let b = b.clone();
        tokio::spawn(async move { b.post(ANTHROPIC, "v1/messages", body).await })
    };
    while b.up.hits.load(Ordering::SeqCst) < 1 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(800)).await;
    let store = UsageStore::with_path(b.usage_path.clone()).unwrap();
    assert_eq!(
        store.reservation_count("agent"),
        1,
        "the reservation expired while its stream was still running"
    );
    let (status, text) = b.post(ANTHROPIC, "v1/messages", body).await;
    assert_eq!(
        status, 429,
        "a second estimate was admitted while the first stream still held its reservation: {text}"
    );

    assert_eq!(first.await.unwrap().0, 200);
    assert_eq!(store.reservation_count("agent"), 0);
    assert_eq!(b.usage().total_tokens(), 20);
    let (status, _) = b.post(ANTHROPIC, "v1/messages", body).await;
    assert_eq!(status, 200);
}
