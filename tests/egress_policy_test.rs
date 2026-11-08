//! Egress policy end to end: exact, wildcard and structured outbound
//! entries, rate limits and calendar-period budgets.

use qontain::network::broker::{AgentPolicy, EgressBroker, connect_allowed};
use qontain::spec::broker::BrokerConfig;
use qontain::spec::outbound::{OutboundEntry, split};
use qontain::spec::{Budget, BudgetPeriod};
use qontain::state::events::{EventKind, EventLog};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;
use std::sync::Arc;

/// An upstream answering every request with `body`.
async fn upstream_with(body: &'static str) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        let app = axum::Router::new().fallback(move || async move { body });
        axum::serve(l, app).await.unwrap();
    });
    a
}

async fn upstream() -> SocketAddr {
    upstream_with("ok").await
}

struct Broker {
    url: String,
    events: std::path::PathBuf,
    usage: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

async fn broker(outbound: &[OutboundEntry]) -> Broker {
    broker_with(outbound, None).await
}

async fn broker_with(outbound: &[OutboundEntry], budget: Option<Budget>) -> Broker {
    let dir = tempfile::tempdir().unwrap();
    let events = dir.path().join("run.jsonl");
    let usage = dir.path().join("u.json");
    let broker =
        EgressBroker::new_insecure_for_tests(UsageStore::with_path(usage.clone()).unwrap());
    broker
        .attach_event_log(Arc::new(
            EventLog::create_at("run", events.clone()).unwrap(),
        ))
        .await;
    let (allowed_hosts, outbound_rules) = split(outbound);
    broker
        .try_register(AgentPolicy {
            agent_name: "a".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts,
            outbound_rules,
            budget,
            ..Default::default()
        })
        .await
        .unwrap();
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(bound.serve());
    Broker {
        url: format!("http://{addr}/egress"),
        events,
        usage,
        _dir: dir,
    }
}
fn denial_reasons(path: &std::path::Path) -> Vec<String> {
    EventLog::read_at(&path.to_path_buf())
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == EventKind::EgressDenied)
        .map(|e| e.detail["reason"].as_str().unwrap_or_default().to_string())
        .collect()
}

#[tokio::test]
async fn structured_entries_restrict_methods_and_paths() {
    let up = upstream().await;
    let outbound: Vec<OutboundEntry> = serde_yaml::from_str(&format!(
        "[{{host: \"=127.0.0.1:{}\", methods: [GET], paths: [/repos/]}}]",
        up.port()
    ))
    .unwrap();
    let b = broker(&outbound).await;
    let client = reqwest::Client::new();
    let target = format!("{}/127.0.0.1:{}", b.url, up.port());
    let status = |r: reqwest::Response| r.status().as_u16();

    assert_eq!(
        status(
            client
                .get(format!("{target}/repos/o/r"))
                .send()
                .await
                .unwrap()
        ),
        200
    );
    assert_eq!(
        status(
            client
                .post(format!("{target}/repos/o/r"))
                .send()
                .await
                .unwrap()
        ),
        403
    );
    assert_eq!(
        status(client.get(format!("{target}/admin")).send().await.unwrap()),
        403
    );
    assert_eq!(
        status(
            client
                .get(format!("{target}/repos/%2e%2e/admin"))
                .send()
                .await
                .unwrap()
        ),
        403,
        "an encoded dot segment cannot climb out of the prefix"
    );
    assert_eq!(
        status(
            client
                .get(format!("{}/localhost:{}/repos/x", b.url, up.port()))
                .send()
                .await
                .unwrap()
        ),
        403
    );
    assert_eq!(
        denial_reasons(&b.events),
        [
            "outside_outbound_rules",
            "outside_outbound_rules",
            "outside_outbound_rules",
            "not_in_allowlist"
        ]
    );
}

#[tokio::test]
async fn an_exact_entry_does_not_open_subdomains() {
    let up = upstream().await;
    let b = broker(&[format!("=127.0.0.1:{}", up.port()).into()]).await;
    let client = reqwest::Client::new();
    let ok = client
        .get(format!("{}/127.0.0.1:{}/x", b.url, up.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
    let sub = client
        .get(format!("{}/a.127.0.0.1:{}/x", b.url, up.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(sub.status(), 403);
}

#[test]
fn the_broker_config_takes_every_entry_form_and_refuses_bad_ones() {
    let config = BrokerConfig::parse(
        "agents:\n  - name: a\n    source_ips: [127.0.0.1]\n    outbound:\n      - api.anthropic.com\n      - =api.openai.com\n      - \"*.example.org\"\n      - {host: api.github.com, methods: [GET], paths: [/repos/]}\n    credentials:\n      api.github.com: {header: authorization, scheme: Bearer, from_env: GH}\n",
    )
    .unwrap();
    let (hosts, rules) = split(&config.agents[0].outbound);
    let policy = AgentPolicy {
        allowed_hosts: hosts,
        outbound_rules: rules,
        ..Default::default()
    };
    assert!(connect_allowed(&policy, "api.anthropic.com", 443));
    assert!(connect_allowed(&policy, "a.example.org", 443));
    assert!(!connect_allowed(&policy, "example.org", 443));
    assert!(!connect_allowed(&policy, "x.api.openai.com", 443));
    assert!(
        !connect_allowed(&policy, "api.github.com", 443),
        "a tunnel would bypass the method and path rules"
    );

    for (entry, needle) in [
        ("{host: a.com, method: [GET]}", "unknown field `method`"),
        ("{host: a.com, paths: [/a/../b]}", "plain segments"),
        ("\"bad host\"", "not a host name"),
    ] {
        let err = BrokerConfig::parse(&format!(
            "agents:\n  - name: a\n    source_ips: [127.0.0.1]\n    outbound: [{entry}]\n"
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains(needle), "{entry}: {err}");
    }
}

fn retry_after(response: &reqwest::Response) -> Option<u64> {
    response
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
}

#[tokio::test]
async fn a_burst_over_requests_per_minute_is_refused_with_retry_after() {
    let up = upstream().await;
    let budget = Budget {
        requests_per_minute: Some(2),
        ..Default::default()
    };
    let b = broker_with(&[format!("127.0.0.1:{}", up.port()).into()], Some(budget)).await;
    let client = reqwest::Client::new();
    let url = format!("{}/127.0.0.1:{}/x", b.url, up.port());
    let mut statuses = Vec::new();
    let mut retry = None;
    for _ in 0..3 {
        let r = client.get(&url).send().await.unwrap();
        statuses.push(r.status().as_u16());
        retry = retry_after(&r);
    }
    assert_eq!(statuses, [200, 200, 429]);
    let retry = retry.expect("Retry-After on the refusal");
    assert!((1..=30).contains(&retry), "{retry}");
    assert_eq!(denial_reasons(&b.events), ["rate_limited"]);
}

#[tokio::test]
async fn tokens_per_minute_refuses_on_the_estimate_with_retry_after() {
    let up = upstream().await;
    let budget = Budget {
        tokens_per_minute: Some(5000),
        ..Default::default()
    };
    let b = broker_with(&[format!("127.0.0.1:{}", up.port()).into()], Some(budget)).await;
    let client = reqwest::Client::new();
    let url = format!("{}/127.0.0.1:{}/v1/messages", b.url, up.port());
    let body = r#"{"model":"claude-haiku-4-5","max_tokens":4000}"#;
    let first = client.post(&url).body(body).send().await.unwrap();
    assert_eq!(first.status(), 200);
    assert_eq!(first.text().await.unwrap(), "ok");
    let second = client.post(&url).body(body).send().await.unwrap();
    assert_eq!(second.status(), 429);
    let retry = retry_after(&second).expect("Retry-After");
    assert!((30..=60).contains(&retry), "{retry}");
    let text = second.text().await.unwrap();
    assert!(text.contains("tokens_per_minute"), "{text}");
    let small = client.post(&url).body(r#"{"model":"m","max_tokens":10}"#);
    assert_eq!(small.send().await.unwrap().status(), 200);
}

/// One request charged 990 tokens, a new run, then another request: its
/// status, and the run's and the day's recorded tokens.
async fn after_a_new_run(period: Option<BudgetPeriod>) -> (u16, u64, u64) {
    let up = upstream_with(r#"{"usage":{"input_tokens":990,"output_tokens":0}}"#).await;
    let budget = Budget {
        max_tokens: Some(1000),
        period,
        ..Default::default()
    };
    let b = broker_with(&[format!("127.0.0.1:{}", up.port()).into()], Some(budget)).await;
    let client = reqwest::Client::new();
    let url = format!("{}/127.0.0.1:{}/v1/messages", b.url, up.port());
    let body = r#"{"model":"claude-haiku-4-5","max_tokens":10}"#;
    let first = client.post(&url).body(body).send().await.unwrap();
    assert_eq!(first.status(), 200);
    first.bytes().await.unwrap();

    let usage = UsageStore::with_path(b.usage.clone()).unwrap();
    qontain::runtime::orchestrator::Orchestrator::reset_run_budgets(&usage, &["a".to_string()])
        .unwrap();
    let second = client.post(&url).body(body).send().await.unwrap();
    let in_day = usage
        .get_period("a", BudgetPeriod::Day)
        .unwrap()
        .total_tokens();
    (
        second.status().as_u16(),
        usage.get("a").unwrap().total_tokens(),
        in_day,
    )
}

#[tokio::test]
async fn a_day_budget_survives_a_run_reset() {
    let (status, run_tokens, day_tokens) = after_a_new_run(Some(BudgetPeriod::Day)).await;
    assert_eq!(status, 429, "the day's 990 tokens still count");
    assert_eq!(run_tokens, 0, "the run's own usage was reset");
    assert_eq!(day_tokens, 990);

    let (status, _, day_tokens) = after_a_new_run(None).await;
    assert_eq!(status, 200, "a per-run budget starts over");
    assert_eq!(day_tokens, 0, "no period usage without a period budget");
}

/// The `(price_source, cost_usd)` of the metered egress event for one
/// request answered with `response`, at `prices`.
async fn priced(response: &'static str, prices: &str) -> (serde_json::Value, f64) {
    let up = upstream_with(response).await;
    let dir = tempfile::tempdir().unwrap();
    let events = dir.path().join("run.jsonl");
    let map: qontain::network::provider::prices::PriceMap = serde_yaml::from_str(prices).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    )
    .with_prices(qontain::network::provider::prices::Prices::from_maps(&[&map]).unwrap());
    broker
        .attach_event_log(Arc::new(
            EventLog::create_at("run", events.clone()).unwrap(),
        ))
        .await;
    broker
        .try_register(AgentPolicy {
            agent_name: "a".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec![format!("127.0.0.1:{}", up.port())],
            ..Default::default()
        })
        .await
        .unwrap();
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(bound.serve());
    let r = reqwest::Client::new()
        .post(format!(
            "http://{addr}/egress/127.0.0.1:{}/v1/messages",
            up.port()
        ))
        .body(r#"{"model":"claude-haiku-4-5","max_tokens":10}"#)
        .send()
        .await
        .unwrap();
    r.bytes().await.unwrap();
    let event = EventLog::read_at(&events)
        .unwrap()
        .into_iter()
        .find(|e| e.kind == EventKind::Egress)
        .unwrap();
    (
        event.detail["price_source"].clone(),
        event.detail["cost_usd"].as_f64().unwrap(),
    )
}

#[tokio::test]
async fn overrides_price_metered_responses_and_the_event_says_so() {
    const USAGE: &str =
        r#"{"model":"claude-haiku-4-5","usage":{"input_tokens":1000000,"output_tokens":1000000}}"#;
    let (source, cost) = priced(USAGE, "{}").await;
    assert_eq!(source, "builtin");
    assert!((cost - 6.0).abs() < 1e-9, "{cost}");

    let (source, cost) = priced(
        USAGE,
        "\"claude-haiku-*\": {input_per_mtok: 0.5, output_per_mtok: 1.5}",
    )
    .await;
    assert_eq!(source, "override");
    assert!((cost - 2.0).abs() < 1e-9, "{cost}");

    let (source, _) = priced(
        r#"{"model":"nobody-knows","usage":{"input_tokens":1,"output_tokens":1}}"#,
        "{}",
    )
    .await;
    assert_eq!(source, "fallback");

    let (source, _) = priced("not metered", "{}").await;
    assert_eq!(
        source, "builtin",
        "charged its estimate, priced at the body's model"
    );
}

#[test]
fn compose_and_broker_config_prices_are_validated() {
    let compose = "agents:\n  a:\n    image: busybox:latest\nprices:\n  my-model: {input_per_mtok: 1, output_per_mtok: 2}\n";
    let spec = qontain::spec::ComposeSpec::parse(compose).unwrap();
    assert_eq!(spec.prices["my-model"].output_per_mtok, 2.0);
    let bad = compose.replace("output_per_mtok: 2", "output_per_mtok: -2");
    assert!(qontain::spec::ComposeSpec::parse(&bad).is_err());
    let typo = compose.replace("output_per_mtok", "output");
    assert!(qontain::spec::ComposeSpec::parse(&typo).is_err());
    let config = BrokerConfig::parse(
        "agents: []\nprices:\n  \"gpt-*\": {input_per_mtok: 1, output_per_mtok: 2, cache_read_per_mtok: 0.1}\n",
    )
    .unwrap();
    assert_eq!(config.prices.len(), 1);
    assert!(
        BrokerConfig::parse("prices:\n  \"*\": {input_per_mtok: 1, output_per_mtok: 1}\n").is_err()
    );
}
