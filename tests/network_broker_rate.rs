//! Per-agent rate limits on egress: a request over `requests_per_minute`
//! or `tokens_per_minute` is refused with a Retry-After before it reaches
//! the upstream.

mod common {
    pub mod network;
    pub mod provider_broker;
}

use common::network::{AGENT, RunningBroker, loopback_policy, upstream_host};
use common::provider_broker::{Answer, ScriptedUpstream, scripted_upstream};
use qontain::network::broker::AgentPolicy;
use qontain::spec::Budget;
use qontain::state::events::EventKind;

async fn rate_limited(budget: Budget) -> (ScriptedUpstream, RunningBroker) {
    let upstream = scripted_upstream(|_: &str| Answer::json("ok")).await;
    let policy = AgentPolicy {
        budget: Some(budget),
        ..loopback_policy(AGENT, &[upstream_host(upstream.addr)])
    };
    let broker = RunningBroker::start(vec![policy], |b| b).await;
    (upstream, broker)
}

fn retry_after(response: &reqwest::Response) -> Option<u64> {
    response
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
}

fn denial_reasons(broker: &RunningBroker) -> Vec<String> {
    broker
        .events()
        .into_iter()
        .filter(|e| e.kind == EventKind::EgressDenied)
        .map(|e| e.detail["reason"].as_str().unwrap_or_default().to_string())
        .collect()
}

#[tokio::test]
async fn a_burst_over_requests_per_minute_is_refused_with_retry_after() {
    let (upstream, broker) = rate_limited(Budget {
        requests_per_minute: Some(2),
        ..Budget::default()
    })
    .await;
    let client = reqwest::Client::new();
    let url = broker.egress_url(&upstream_host(upstream.addr), "x");
    let mut statuses = Vec::new();
    let mut retry = None;
    for _ in 0..3 {
        let response = client
            .get(&url)
            .send()
            .await
            .expect("send through the broker");
        statuses.push(response.status().as_u16());
        retry = retry_after(&response);
    }

    assert_eq!(statuses, [200, 200, 429]);
    // At two a minute, one request refills in 30s.
    let retry = retry.expect("Retry-After on the refusal");
    assert!((1..=30).contains(&retry), "{retry}");
    assert_eq!(denial_reasons(&broker), ["rate_limited"]);
    assert_eq!(
        upstream.hits(),
        2,
        "the refused request reached the upstream"
    );
}

#[tokio::test]
async fn tokens_per_minute_refuses_on_the_estimate_with_retry_after() {
    let (upstream, broker) = rate_limited(Budget {
        tokens_per_minute: Some(5000),
        ..Budget::default()
    })
    .await;
    let client = reqwest::Client::new();
    let url = broker.egress_url(&upstream_host(upstream.addr), "v1/messages");
    // Estimated at about 4000 tokens: one fits a 5000-token minute, a
    // second waits most of it.
    let large = r#"{"model":"claude-haiku-4-5","max_tokens":4000}"#;
    let first = client.post(&url).body(large).send().await.expect("send");
    assert_eq!(first.status(), 200);
    assert_eq!(first.text().await.expect("read the response"), "ok");

    let second = client.post(&url).body(large).send().await.expect("send");
    assert_eq!(second.status(), 429);
    let retry = retry_after(&second).expect("Retry-After on the refusal");
    assert!((30..=60).contains(&retry), "{retry}");
    let text = second.text().await.expect("read the refusal");
    assert!(text.contains("tokens_per_minute"), "{text}");
    assert_eq!(
        upstream.hits(),
        1,
        "the refused request reached the upstream"
    );

    let small = client.post(&url).body(r#"{"model":"m","max_tokens":10}"#);
    assert_eq!(small.send().await.expect("send").status(), 200);
    assert_eq!(denial_reasons(&broker), ["rate_limited"]);
}
