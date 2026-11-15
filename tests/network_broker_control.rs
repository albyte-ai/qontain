//! Operator endpoints and the circuit breaker
//! (src/network/broker/control.rs): `/control/breaker`, `/metrics`, and
//! egress halting while the breaker is tripped.

mod common {
    pub mod logs;
    pub mod network;
    pub mod upstreams;
}

use common::network::{AGENT, RunningBroker, loopback_policy, upstream_host, wait_until};
use common::upstreams::{RecordingUpstream, Reply};
use rstest::rstest;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

const AGENT_TOKEN: &str = "agent-token";
const OPERATOR_TOKEN: &str = "operator-token";
const BREAKER: &str = "/control/breaker";
const TRIP: &str = r#"{"tripped":true}"#;
const RESET: &str = r#"{"tripped":false}"#;
const SENDERS: usize = 16;
/// Upstream arrivals before the burst test trips the breaker.
const HITS_BEFORE_TRIP: usize = 50;

#[derive(Default, Clone, Copy)]
struct Tokens {
    auth: Option<&'static str>,
    control: Option<&'static str>,
    metrics_auth: bool,
}

const NO_TOKENS: Tokens = Tokens {
    auth: None,
    control: None,
    metrics_auth: false,
};
const BOTH_TOKENS: Tokens = Tokens {
    auth: Some(AGENT_TOKEN),
    control: Some(OPERATOR_TOKEN),
    metrics_auth: false,
};
const CONTROL_ONLY: Tokens = Tokens {
    auth: None,
    control: Some(OPERATOR_TOKEN),
    metrics_auth: false,
};

struct Setup {
    upstream: RecordingUpstream,
    broker: RunningBroker,
    breaker: Arc<AtomicBool>,
}

impl Setup {
    async fn start(tokens: Tokens) -> Self {
        let upstream = RecordingUpstream::start(Reply::new("text/plain", "ok")).await;
        let mut breaker = None;
        let broker = RunningBroker::start(
            vec![loopback_policy(AGENT, &[upstream_host(upstream.addr)])],
            |b| {
                let b = b
                    .with_auth_token(tokens.auth.map(String::from))
                    .with_control_token(tokens.control.map(String::from))
                    .with_metrics_auth(tokens.metrics_auth);
                breaker = Some(b.breaker());
                b
            },
        )
        .await;
        Self {
            upstream,
            broker,
            breaker: breaker.expect("configured"),
        }
    }

    fn egress_url(&self) -> String {
        self.broker
            .egress_url(&upstream_host(self.upstream.addr), "v1/messages")
    }

    async fn egress(&self) -> reqwest::Response {
        reqwest::Client::new()
            .post(self.egress_url())
            .body("{}")
            .send()
            .await
            .unwrap()
    }

    async fn set_breaker(&self, bearer: Option<&str>, body: &str) -> reqwest::Response {
        let mut request = reqwest::Client::new()
            .post(self.broker.url(BREAKER))
            .body(body.to_string());
        if let Some(token) = bearer {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        request.send().await.unwrap()
    }

    async fn get(&self, path: &str, bearer: Option<&str>) -> reqwest::Response {
        let mut request = reqwest::Client::new().get(self.broker.url(path));
        if let Some(token) = bearer {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        request.send().await.unwrap()
    }

    fn is_tripped(&self) -> bool {
        self.breaker.load(Ordering::SeqCst)
    }
}

#[tokio::test]
async fn a_tripped_breaker_halts_egress_with_503_while_health_still_answers() {
    let setup = Setup::start(NO_TOKENS).await;
    assert_eq!(setup.egress().await.status(), 200);

    setup.breaker.store(true, Ordering::SeqCst);

    let halted = setup.egress().await;
    assert_eq!(halted.status(), 503);
    assert!(halted.text().await.unwrap().contains("circuit breaker"));
    assert_eq!(
        setup.upstream.hits(),
        1,
        "a halted request reached the upstream"
    );
    assert_eq!(setup.get("/healthz", None).await.status(), 200);
}

#[tokio::test]
async fn the_operator_trips_and_resets_the_breaker_without_a_restart() {
    let (logs, _logging) = common::logs::capture();
    let setup = Setup::start(CONTROL_ONLY).await;
    assert_eq!(setup.egress().await.status(), 200);
    let state = setup.get(BREAKER, None).await;
    assert_eq!(state.status(), 200);
    assert_eq!(
        state.json::<serde_json::Value>().await.unwrap()["tripped"],
        false
    );

    let tripped = setup.set_breaker(Some(OPERATOR_TOKEN), TRIP).await;
    assert_eq!(tripped.status(), 200);
    assert_eq!(
        tripped.json::<serde_json::Value>().await.unwrap()["tripped"],
        true
    );
    assert_eq!(setup.egress().await.status(), 503);
    assert_eq!(setup.upstream.hits(), 1);

    let reset = setup.set_breaker(Some(OPERATOR_TOKEN), RESET).await;
    assert_eq!(reset.status(), 200);
    assert_eq!(
        reset.json::<serde_json::Value>().await.unwrap()["tripped"],
        false
    );
    assert_eq!(setup.egress().await.status(), 200);
    assert_eq!(setup.upstream.hits(), 2);
    let changes = logs.lines_with("Circuit breaker set via control endpoint");
    assert_eq!(changes.len(), 2, "{}", logs.text());
    assert!(changes[0].contains("WARN") && changes[0].contains("tripped=true"));
    assert!(changes[1].contains("tripped=false"), "{changes:?}");
}

#[rstest]
#[case::no_control_token_configured(NO_TOKENS, None, 403)]
#[case::no_control_token_configured_any_bearer(NO_TOKENS, Some(OPERATOR_TOKEN), 403)]
#[case::no_token_presented(BOTH_TOKENS, None, 403)]
#[case::the_token_agents_hold(BOTH_TOKENS, Some(AGENT_TOKEN), 403)]
#[case::the_control_token(BOTH_TOKENS, Some(OPERATOR_TOKEN), 200)]
#[tokio::test]
async fn only_the_control_token_changes_the_breaker(
    #[case] tokens: Tokens,
    #[case] presented: Option<&str>,
    #[case] status: u16,
) {
    let setup = Setup::start(tokens).await;

    let response = setup.set_breaker(presented, TRIP).await;

    assert_eq!(response.status(), status);
    assert_eq!(setup.is_tripped(), status == 200);
}

#[rstest]
#[case::auth_on_without_a_token(BOTH_TOKENS, None, 401)]
#[case::auth_on_with_the_agent_token(BOTH_TOKENS, Some(AGENT_TOKEN), 200)]
#[case::auth_off(NO_TOKENS, None, 200)]
#[tokio::test]
async fn reading_the_breaker_state_needs_the_broker_token(
    #[case] tokens: Tokens,
    #[case] presented: Option<&str>,
    #[case] status: u16,
) {
    let setup = Setup::start(tokens).await;
    setup.breaker.store(true, Ordering::SeqCst);

    let response = setup.get(BREAKER, presented).await;

    assert_eq!(response.status(), status);
    if status == 200 {
        assert_eq!(
            response.json::<serde_json::Value>().await.unwrap()["tripped"],
            true
        );
    }
}

#[rstest]
#[case::not_json("not json")]
#[case::not_a_boolean(r#"{"tripped":"yes"}"#)]
#[case::no_field("{}")]
#[tokio::test]
async fn a_breaker_change_without_a_boolean_tripped_field_is_rejected(#[case] body: &str) {
    let setup = Setup::start(CONTROL_ONLY).await;

    let response = setup.set_breaker(Some(OPERATOR_TOKEN), body).await;

    assert_eq!(response.status(), 422);
    assert!(!setup.is_tripped());
}

#[rstest]
#[case::open_by_default_with_auth_on(Some(AGENT_TOKEN), false, None, 200)]
#[case::opt_in_without_a_token(Some(AGENT_TOKEN), true, None, 401)]
#[case::opt_in_with_the_token(Some(AGENT_TOKEN), true, Some(AGENT_TOKEN), 200)]
#[case::opt_in_without_an_auth_token_configured(None, true, None, 200)]
#[tokio::test]
async fn metrics_need_the_broker_token_only_when_opted_in_and_health_never_does(
    #[case] auth: Option<&'static str>,
    #[case] metrics_auth: bool,
    #[case] presented: Option<&str>,
    #[case] status: u16,
) {
    let setup = Setup::start(Tokens {
        auth,
        metrics_auth,
        ..NO_TOKENS
    })
    .await;

    let metrics = setup.get("/metrics", presented).await;

    assert_eq!(metrics.status(), status);
    if status == 200 {
        assert!(
            metrics
                .text()
                .await
                .unwrap()
                .contains("qontain_egress_requests_total")
        );
    }
    assert_eq!(setup.get("/healthz", None).await.status(), 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn tripping_the_breaker_mid_burst_stops_every_later_request() {
    let setup = Setup::start(NO_TOKENS).await;
    let url = setup.egress_url();

    // Each sender runs until it has sent one request after seeing the
    // breaker tripped, recording for every request whether it had.
    let senders: Vec<_> = (0..SENDERS)
        .map(|_| {
            let (url, breaker) = (url.clone(), setup.breaker.clone());
            tokio::spawn(async move {
                let client = reqwest::Client::new();
                let mut sent = Vec::new();
                loop {
                    let tripped_before = breaker.load(Ordering::SeqCst);
                    let status = client.post(&url).body("{}").send().await.unwrap().status();
                    sent.push((tripped_before, status.as_u16()));
                    if tripped_before {
                        return sent;
                    }
                }
            })
        })
        .collect();
    wait_until("the burst has reached the upstream", || {
        setup.upstream.hits() >= HITS_BEFORE_TRIP
    })
    .await;
    setup.breaker.store(true, Ordering::SeqCst);
    let hits_at_trip = setup.upstream.hits();

    let mut admitted = 0;
    for sender in senders {
        for (tripped_before, status) in sender.await.unwrap() {
            if tripped_before {
                assert_eq!(status, 503, "a request sent after the trip was not refused");
            } else {
                assert!(status == 200 || status == 503, "{status}");
            }
            admitted += usize::from(status == 200);
        }
    }

    let hits = setup.upstream.hits();
    assert!(admitted >= HITS_BEFORE_TRIP);
    assert_eq!(hits, admitted, "a refused request reached the upstream");
    // Only requests already past the gate when it tripped, at most one per
    // sender, may still arrive.
    assert!(
        hits <= hits_at_trip + SENDERS,
        "{hits} > {hits_at_trip} + {SENDERS} in flight"
    );
    assert!(setup.is_tripped());
}
