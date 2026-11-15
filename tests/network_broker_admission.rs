//! Budget admission on the egress path: each request reserves its estimate
//! before it is sent, so a request that would pass the agent's budget or
//! the aggregate cost ceiling is refused before it reaches the upstream,
//! and `on_exceed` decides what happens to one over budget.

mod common {
    pub mod network;
    pub mod provider_broker;
}

use common::network::{
    AGENT, LOOPBACK_IP, RunningBroker, loopback_policy, upstream_host, wait_until,
};
use common::provider_broker::{
    ANTHROPIC, Answer, GEMINI, OPENAI, ProviderBroker, ScriptedUpstream, Setup, budget,
    scripted_upstream,
};
use qontain::network::broker::AgentPolicy;
use qontain::spec::{Budget, BudgetAction, BudgetPeriod};
use qontain::state::events::{EventKind, Outcome};
use qontain::state::usage::UsageStore;
use rstest::rstest;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

const MESSAGES: &str = "v1/messages";

/// An upstream answering every request with `body`.
async fn answering(body: &'static str) -> ScriptedUpstream {
    scripted_upstream(move |_: &str| Answer::json(body)).await
}

/// A broker for `AGENT` on loopback, allowed to reach `upstream`, under
/// `budget`.
async fn budgeted(upstream: &ScriptedUpstream, budget: Option<Budget>) -> RunningBroker {
    let policy = AgentPolicy {
        budget,
        ..loopback_policy(AGENT, &[upstream_host(upstream.addr)])
    };
    RunningBroker::start(vec![policy], |b| b).await
}

/// POST `body` to `url`: the status and the response text.
async fn send(client: &reqwest::Client, url: &str, body: impl Into<String>) -> (u16, String) {
    let response = client
        .post(url)
        .body(body.into())
        .send()
        .await
        .expect("send through the broker");
    let status = response.status().as_u16();
    (status, response.text().await.unwrap_or_default())
}

fn token_budget(max_tokens: u64) -> Budget {
    Budget {
        max_tokens: Some(max_tokens),
        on_exceed: BudgetAction::Stop,
        ..Budget::default()
    }
}

#[rstest]
#[case::anthropic_token_counting("POST", ANTHROPIC, "v1/messages/count_tokens")]
#[case::openai_model_listing("GET", OPENAI, "v1/models")]
#[case::gemini_token_counting("POST", GEMINI, "v1beta/models/gemini-2.5-pro:countTokens")]
#[tokio::test]
async fn a_known_free_endpoint_passes_a_budget_too_small_for_any_generation(
    #[case] method: reqwest::Method,
    #[case] host: &str,
    #[case] path: &str,
) {
    let b = ProviderBroker::start(
        Setup {
            budget: Some(budget("max_tokens: 10")),
            ..Setup::default()
        },
        |_: &str| Answer::json(r#"{"id":"free"}"#),
    )
    .await;
    let response = reqwest::Client::new()
        .request(method, b.url(host, path))
        .body(r#"{"model":"claude-opus-4-1"}"#)
        .send()
        .await
        .expect("send through the broker");
    assert_eq!(response.status(), 200);
    assert_eq!(b.upstream.hits(), 1);
    let usage = b.broker.usage(AGENT);
    assert_eq!((usage.total_tokens(), usage.cost_usd), (0, 0.0));
}

/// What the agent's upstream bills every call: 1000 tokens.
const THOUSAND_TOKENS: &str = r#"{"id":"msg_01","model":"claude-sonnet-4-5","content":[],"usage":{"input_tokens":600,"output_tokens":400}}"#;

#[tokio::test]
async fn a_request_is_refused_once_recorded_usage_plus_its_estimate_passes_the_token_budget() {
    let upstream = answering(THOUSAND_TOKENS).await;
    let broker = budgeted(&upstream, Some(token_budget(2200))).await;
    let client = reqwest::Client::new();
    let url = broker.egress_url(&upstream_host(upstream.addr), MESSAGES);
    // Estimated at 18 / 4 + 100 = 104 tokens: admitted after 0, 1000 and
    // 2000 recorded tokens, refused after 3000.
    let body = r#"{"max_tokens":100}"#;
    for _ in 0..3 {
        assert_eq!(send(&client, &url, body).await.0, 200);
    }

    let (status, text) = send(&client, &url, body).await;
    assert_eq!(status, 429, "{text}");
    assert!(text.contains("budget exhausted"), "{text}");
    assert_eq!(
        upstream.hits(),
        3,
        "the refused request reached the upstream"
    );
    let usage = broker.usage(AGENT);
    assert_eq!((usage.requests, usage.total_tokens()), (3, 3000));
    let denied = broker.events().pop().expect("a denial event");
    assert_eq!(denied.kind, EventKind::EgressDenied);
    assert_eq!(denied.detail["reason"], "budget_exhausted");
}

#[tokio::test]
async fn a_request_whose_own_estimate_exceeds_the_budget_is_refused() {
    let upstream = answering(THOUSAND_TOKENS).await;
    let broker = budgeted(&upstream, Some(token_budget(1000))).await;
    let client = reqwest::Client::new();
    let url = broker.egress_url(&upstream_host(upstream.addr), MESSAGES);

    let (status, text) = send(&client, &url, r#"{"max_tokens":5000}"#).await;
    assert_eq!(status, 429, "{text}");
    assert_eq!(upstream.hits(), 0);
    assert_eq!(send(&client, &url, r#"{"max_tokens":500}"#).await.0, 200);
    assert_eq!(upstream.hits(), 1);
}

#[tokio::test]
async fn a_request_past_the_cost_budget_is_refused_before_it_reaches_the_upstream() {
    let upstream = answering(THOUSAND_TOKENS).await;
    let policy = AgentPolicy {
        budget: Some(Budget {
            max_cost_usd: Some(1.0),
            on_exceed: BudgetAction::Stop,
            ..Budget::default()
        }),
        ..loopback_policy(AGENT, &[upstream_host(upstream.addr)])
    };
    let broker = RunningBroker::start(vec![policy], |b| {
        b.usage()
            .record(AGENT, 0, 0, 5.0, 0, 0)
            .expect("record earlier spend");
        b
    })
    .await;
    let url = broker.egress_url(&upstream_host(upstream.addr), MESSAGES);

    let (status, text) = send(&reqwest::Client::new(), &url, "{}").await;
    assert_eq!(status, 429, "{text}");
    assert_eq!(upstream.hits(), 0);
    assert_eq!(broker.usage(AGENT).cost_usd, 5.0, "the refusal was charged");
}

/// Earlier usage of an agent whose budget is `OVER_BUDGET_LIMIT` tokens.
const OVER_BUDGET_SPENT: u64 = 2000;
const OVER_BUDGET_LIMIT: u64 = 1000;

#[rstest]
#[case::stop(
    BudgetAction::Stop,
    429,
    0,
    EventKind::EgressDenied,
    Outcome::DeniedBudget
)]
#[case::pause_does_not_let_it_spend(
    BudgetAction::Pause,
    429,
    0,
    EventKind::EgressDenied,
    Outcome::DeniedBudget
)]
#[case::warn_sends_and_meters_it(
    BudgetAction::Warn,
    200,
    1,
    EventKind::Egress,
    Outcome::AllowedOverBudget
)]
#[tokio::test]
async fn on_exceed_decides_whether_an_over_budget_request_is_sent(
    #[case] on_exceed: BudgetAction,
    #[case] expected_status: u16,
    #[case] expected_sent: usize,
    #[case] expected_kind: EventKind,
    #[case] expected_outcome: Outcome,
) {
    let upstream = answering(THOUSAND_TOKENS).await;
    let policy = AgentPolicy {
        budget: Some(Budget {
            on_exceed,
            ..token_budget(OVER_BUDGET_LIMIT)
        }),
        ..loopback_policy(AGENT, &[upstream_host(upstream.addr)])
    };
    let broker = RunningBroker::start(vec![policy], |b| {
        b.usage()
            .record(AGENT, OVER_BUDGET_SPENT, 0, 0.0, 0, 0)
            .expect("record earlier usage");
        b
    })
    .await;
    let url = broker.egress_url(&upstream_host(upstream.addr), MESSAGES);

    let (status, text) = send(&reqwest::Client::new(), &url, r#"{"max_tokens":100}"#).await;
    assert_eq!(status, expected_status, "{text}");
    assert_eq!(upstream.hits(), expected_sent);
    let usage = broker.usage(AGENT);
    let sent = expected_sent as u64;
    assert_eq!(usage.total_tokens(), OVER_BUDGET_SPENT + sent * 1000);
    assert_eq!(usage.requests, 1 + sent);
    let store = UsageStore::with_path(broker.files.usage_path.clone()).expect("open the ledger");
    assert_eq!(
        store.reservation_count(AGENT),
        0,
        "a reservation was never released"
    );

    let events = broker.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].kind, expected_kind);
    assert_eq!(events[0].outcome(), Some(expected_outcome));
    if expected_sent == 1 {
        assert_eq!(events[0].detail["prompt_tokens"], 600);
    }
}

#[rstest]
#[case::a_day_budget_keeps_the_days_usage(Some(BudgetPeriod::Day), 429, 990)]
#[case::a_per_run_budget_starts_over(None, 200, 0)]
#[tokio::test]
async fn a_run_reset_clears_the_runs_usage_but_not_the_periods(
    #[case] period: Option<BudgetPeriod>,
    #[case] status_after_reset: u16,
    #[case] day_tokens: u64,
) {
    let upstream = answering(r#"{"usage":{"input_tokens":990,"output_tokens":0}}"#).await;
    let budget = Budget {
        max_tokens: Some(1000),
        period,
        ..Budget::default()
    };
    let broker = budgeted(&upstream, Some(budget)).await;
    let client = reqwest::Client::new();
    let url = broker.egress_url(&upstream_host(upstream.addr), MESSAGES);
    let body = r#"{"model":"claude-haiku-4-5","max_tokens":10}"#;
    assert_eq!(send(&client, &url, body).await.0, 200);

    let usage = UsageStore::with_path(broker.files.usage_path.clone()).expect("open the ledger");
    usage.reset(AGENT).expect("reset the run");
    assert_eq!(usage.get(AGENT).expect("read the ledger").total_tokens(), 0);
    let (status, text) = send(&client, &url, body).await;
    assert_eq!(status, status_after_reset, "{text}");
    let in_day = usage
        .get_period(AGENT, BudgetPeriod::Day)
        .expect("read the day's usage")
        .total_tokens();
    assert_eq!(in_day, day_tokens);
    let sent_after_reset = usize::from(status_after_reset == 200);
    assert_eq!(upstream.hits(), 1 + sent_after_reset);
}

/// Requests in each burst; enough to race many past admission at once.
const BURST: usize = 50;

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_concurrent_burst_never_spends_past_the_token_budget() {
    // 1 input and 500 output tokens, within the request's max_tokens as a
    // real response is.
    let upstream = answering(
        r#"{"model":"claude-sonnet-4-5","usage":{"input_tokens":1,"output_tokens":500}}"#,
    )
    .await;
    let broker = budgeted(&upstream, Some(token_budget(1000))).await;
    let url = broker.egress_url(&upstream_host(upstream.addr), MESSAGES);

    // Estimated at 18 / 4 + 500 = 504 tokens: two estimates pass 1000.
    let burst: Vec<_> = (0..BURST)
        .map(|_| {
            let url = url.clone();
            tokio::spawn(async move {
                send(&reqwest::Client::new(), &url, r#"{"max_tokens":500}"#)
                    .await
                    .0
            })
        })
        .collect();
    let mut statuses = BTreeMap::<u16, usize>::new();
    for request in burst {
        *statuses
            .entry(request.await.expect("request task"))
            .or_default() += 1;
    }

    assert_eq!(statuses, BTreeMap::from([(200, 1), (429, BURST - 1)]));
    assert_eq!(upstream.hits(), 1, "a refused request reached the upstream");
    assert_eq!(broker.usage(AGENT).total_tokens(), 501);
}

#[tokio::test]
async fn reservations_are_released_so_serial_requests_within_the_budget_succeed() {
    let upstream = answering(
        r#"{"model":"claude-sonnet-4-5","usage":{"input_tokens":1,"output_tokens":999}}"#,
    )
    .await;
    let broker = budgeted(&upstream, Some(token_budget(10_000))).await;
    let client = reqwest::Client::new();
    let url = broker.egress_url(&upstream_host(upstream.addr), MESSAGES);

    // Estimated at 1004 tokens and billed 1000: after k calls,
    // k * 1000 + 1004 <= 10000 admits the first 9.
    let mut statuses = Vec::new();
    for _ in 0..10 {
        statuses.push(send(&client, &url, r#"{"max_tokens":1000}"#).await.0);
    }
    assert_eq!(
        &statuses[..9],
        &[200; 9],
        "reservations leaked: {statuses:?}"
    );
    assert_eq!(statuses[9], 429);
    assert_eq!(upstream.hits(), 9);
}

const CONTROL_TOKEN: &str = "ceiling-control-token";
/// Agent `CEILING_A` (from loopback, at most `cap_a` in flight) has a
/// budget; agent `CEILING_B` (from `SECOND_LOOPBACK_IP`) has none. Both
/// count against the ceiling.
const CEILING_A: &str = "a";
const CEILING_B: &str = "b";
const SECOND_LOOPBACK_IP: &str = "127.0.0.2";
/// claude-sonnet-4-5, dollars per token.
const INPUT_PER_TOKEN: f64 = 3.0 / 1e6;
const OUTPUT_PER_TOKEN: f64 = 15.0 / 1e6;
/// How long the ceiling upstream takes to answer, so a burst overlaps.
const CEILING_UPSTREAM_LATENCY: Duration = Duration::from_millis(20);

/// An upstream billing half again the input the broker estimates
/// (body / 4) and `output` output tokens (the request's `max_tokens` if
/// None); counts the requests it served and what it billed, in
/// micro-dollars.
struct BillingUpstream {
    addr: std::net::SocketAddr,
    hits: Arc<AtomicUsize>,
    billed_micros: Arc<AtomicU64>,
}

impl BillingUpstream {
    async fn start(output: Option<u64>) -> Self {
        let hits = Arc::new(AtomicUsize::new(0));
        let billed_micros = Arc::new(AtomicU64::new(0));
        let (served, billed) = (hits.clone(), billed_micros.clone());
        let router = axum::Router::new().fallback(move |body: axum::body::Bytes| {
            let (served, billed) = (served.clone(), billed.clone());
            async move {
                served.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(CEILING_UPSTREAM_LATENCY).await;
                let request: serde_json::Value =
                    serde_json::from_slice(&body).expect("a JSON request");
                let output = output.unwrap_or_else(|| {
                    request["max_tokens"].as_u64().expect("a max_tokens request")
                });
                let input = body.len() as u64 / 4 * 3 / 2;
                let cost = input as f64 * INPUT_PER_TOKEN + output as f64 * OUTPUT_PER_TOKEN;
                billed.fetch_add((cost * 1e6).round() as u64, Ordering::SeqCst);
                (
                    [("content-type", "application/json")],
                    format!(
                        r#"{{"model":"claude-sonnet-4-5","usage":{{"input_tokens":{input},"output_tokens":{output}}}}}"#
                    ),
                )
            }
        });
        let addr = common::network::serve_upstream(router).await;
        Self {
            addr,
            hits,
            billed_micros,
        }
    }

    fn billed(&self) -> f64 {
        self.billed_micros.load(Ordering::SeqCst) as f64 / 1e6
    }
}

async fn ceiling_broker(upstream: &BillingUpstream, ceiling: f64, cap_a: u32) -> RunningBroker {
    let hosts = [upstream_host(upstream.addr)];
    let a = AgentPolicy {
        budget: Some(Budget {
            max_concurrent_requests: Some(cap_a),
            ..Budget::default()
        }),
        ..loopback_policy(CEILING_A, &hosts)
    };
    let b = AgentPolicy {
        source_ips: vec![SECOND_LOOPBACK_IP.into()],
        ..loopback_policy(CEILING_B, &hosts)
    };
    RunningBroker::start(vec![a, b], |broker| {
        broker
            .with_control_token(Some(CONTROL_TOKEN.into()))
            .with_cost_ceiling([CEILING_A, CEILING_B], ceiling)
    })
    .await
}

fn client_from(source: &str) -> reqwest::Client {
    reqwest::Client::builder()
        .local_address(source.parse::<IpAddr>().expect("a loopback address"))
        .build()
        .expect("build a client")
}

fn sonnet_request(max_tokens: u64, pad: usize) -> String {
    format!(
        r#"{{"model":"claude-sonnet-4-5","max_tokens":{max_tokens},"pad":"{}"}}"#,
        "x".repeat(pad)
    )
}

async fn is_tripped(broker: &RunningBroker) -> bool {
    let state: serde_json::Value = reqwest::get(broker.url("/control/breaker"))
        .await
        .expect("read the breaker")
        .json()
        .await
        .expect("a JSON breaker state");
    state["tripped"].as_bool().expect("a tripped flag")
}

async fn set_breaker(broker: &RunningBroker, token: &str, tripped: bool) -> u16 {
    reqwest::Client::new()
        .post(broker.url("/control/breaker"))
        .bearer_auth(token)
        .body(format!(r#"{{"tripped":{tripped}}}"#))
        .send()
        .await
        .expect("set the breaker")
        .status()
        .as_u16()
}

fn ceiling_denials(broker: &RunningBroker) -> usize {
    broker
        .events()
        .iter()
        .filter(|e| e.kind == EventKind::EgressDenied && e.detail["reason"] == "cost_ceiling")
        .count()
}

const BREAKER_MESSAGE: &str = "circuit breaker tripped";

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_concurrent_burst_across_agents_stays_within_the_ceiling_and_its_overrun_bound() {
    const WORKERS: usize = 64;
    const REQUESTS_PER_WORKER: usize = 500;
    const MIN_PAD: usize = 400;
    const MAX_PAD: usize = 1200;
    /// Bytes of a request besides its pad.
    const REQUEST_OVERHEAD: usize = 60;
    const RETRY_PAUSE: Duration = Duration::from_millis(5);
    let ceiling = 0.05;
    let cap_a = 4;
    let upstream = BillingUpstream::start(None).await;
    let broker = ceiling_broker(&upstream, ceiling, cap_a).await;
    let url = broker.egress_url(&upstream_host(upstream.addr), MESSAGES);

    let workers: Vec<_> = (0..WORKERS)
        .map(|w| {
            let url = url.clone();
            let source = if w % 2 == 0 {
                LOOPBACK_IP
            } else {
                SECOND_LOOPBACK_IP
            };
            tokio::spawn(async move {
                let client = client_from(source);
                let mut seen = Vec::new();
                for i in 0..REQUESTS_PER_WORKER {
                    let pad = MIN_PAD + (w * 37 + i * 11) % (MAX_PAD - MIN_PAD);
                    let (status, text) = send(&client, &url, sonnet_request(200, pad)).await;
                    seen.push(status);
                    if status == 503 {
                        assert!(text.contains(BREAKER_MESSAGE), "{text}");
                        break;
                    }
                    if status != 200 {
                        tokio::time::sleep(RETRY_PAUSE).await;
                    }
                }
                seen
            })
        })
        .collect();
    let mut statuses = BTreeMap::<u16, usize>::new();
    for worker in workers {
        for status in worker.await.expect("worker task") {
            *statuses.entry(status).or_default() += 1;
        }
    }

    let committed = || {
        let store =
            UsageStore::with_path(broker.files.usage_path.clone()).expect("open the ledger");
        store.get(CEILING_A).expect("read a").cost_usd
            + store.get(CEILING_B).expect("read b").cost_usd
    };
    wait_until("every billed response is committed", || {
        (upstream.billed() - committed()).abs() < 1e-4
    })
    .await;
    let committed = committed();
    // A request is estimated at body / 4 input tokens and billed half
    // again that, so each one in flight can overrun by this much.
    let max_overrun = ((MAX_PAD + REQUEST_OVERHEAD) / 4 / 2) as f64 * INPUT_PER_TOKEN;
    let bound = f64::from(cap_a + 16) * max_overrun;
    assert!(
        committed <= ceiling + bound,
        "committed {committed} > ceiling {ceiling} + bound {bound}: {statuses:?}"
    );
    assert!(
        committed >= ceiling * 0.8,
        "only {committed} of {ceiling} spent"
    );
    assert_eq!(
        upstream.hits.load(Ordering::SeqCst),
        statuses[&200],
        "a refused request reached the upstream: {statuses:?}"
    );
    assert!(
        statuses.get(&503).copied().unwrap_or(0) >= WORKERS,
        "{statuses:?}"
    );
    assert!(is_tripped(&broker).await);
    let (status, text) = send(
        &client_from(SECOND_LOOPBACK_IP),
        &url,
        sonnet_request(1, 10),
    )
    .await;
    assert_eq!(status, 503, "{text}");
    assert!(text.contains(BREAKER_MESSAGE), "{text}");
}

#[tokio::test]
async fn the_request_that_would_pass_the_ceiling_trips_it_once_and_a_reset_reopens() {
    // Billed 10 output tokens, far below the estimates.
    let upstream = BillingUpstream::start(Some(10)).await;
    let broker = ceiling_broker(&upstream, 0.025, 4).await;
    let url = broker.egress_url(&upstream_host(upstream.addr), MESSAGES);
    let a = client_from(LOOPBACK_IP);
    let b = client_from(SECOND_LOOPBACK_IP);

    // Estimated at about $0.015 each.
    assert_eq!(send(&a, &url, sonnet_request(1000, 10)).await.0, 200);
    assert_eq!(send(&a, &url, sonnet_request(1000, 10)).await.0, 200);
    assert!(!is_tripped(&broker).await);
    // About $0.03: committed spend plus this estimate passes $0.025.
    let (status, text) = send(&a, &url, sonnet_request(2000, 10)).await;
    assert_eq!(status, 503, "{text}");
    assert!(text.contains(BREAKER_MESSAGE), "{text}");
    assert!(is_tripped(&broker).await);
    assert_eq!(send(&b, &url, sonnet_request(1, 10)).await.0, 503);
    assert_eq!(
        ceiling_denials(&broker),
        1,
        "the ceiling tripped more than once"
    );
    assert_eq!(upstream.hits.load(Ordering::SeqCst), 2);

    assert_eq!(set_breaker(&broker, "wrong", false).await, 403);
    assert!(is_tripped(&broker).await);
    assert_eq!(set_breaker(&broker, CONTROL_TOKEN, false).await, 200);
    assert!(!is_tripped(&broker).await);
    assert_eq!(send(&b, &url, sonnet_request(100, 10)).await.0, 200);
    assert_eq!(send(&a, &url, sonnet_request(2000, 10)).await.0, 503);
    assert!(is_tripped(&broker).await, "the ceiling trips again");
    assert_eq!(ceiling_denials(&broker), 2);
    assert_eq!(upstream.hits.load(Ordering::SeqCst), 3);
}
