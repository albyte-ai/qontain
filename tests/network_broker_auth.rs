//! The broker token agents present on egress
//! (src/network/broker/auth.rs).

mod common {
    pub mod network;
    pub mod upstreams;
}

use common::network::{AGENT, RunningBroker, loopback_policy, upstream_host};
use common::upstreams::{RecordingUpstream, Reply};
use rstest::rstest;

const BROKER_TOKEN: &str = "s3cret";
const BURST: usize = 100;

async fn broker_requiring(token: Option<&str>, upstream: &RecordingUpstream) -> RunningBroker {
    let token = token.map(String::from);
    RunningBroker::start(
        vec![loopback_policy(AGENT, &[upstream_host(upstream.addr)])],
        |b| b.with_auth_token(token),
    )
    .await
}

fn egress_url(broker: &RunningBroker, upstream: &RecordingUpstream) -> String {
    broker.egress_url(&upstream_host(upstream.addr), "v1/messages")
}

#[rstest]
#[case::no_token(None, 401)]
#[case::wrong_bearer(Some(("authorization", "Bearer nope")), 401)]
#[case::bearer(Some(("authorization", "Bearer s3cret")), 200)]
#[case::lower_case_bearer(Some(("authorization", "bearer s3cret")), 200)]
#[case::upper_case_bearer(Some(("authorization", "BEARER s3cret")), 200)]
#[case::bearer_with_the_token_as_a_prefix(Some(("authorization", "Bearer s3cret-but-longer")), 401)]
#[case::dedicated_header(Some(("x-qontain-token", "s3cret")), 200)]
#[case::wrong_dedicated_header(Some(("x-qontain-token", "wrong")), 401)]
#[tokio::test]
async fn egress_is_admitted_only_with_the_broker_token(
    #[case] presented: Option<(&str, &str)>,
    #[case] status: u16,
) {
    let upstream = RecordingUpstream::start(Reply::new("text/plain", "ok")).await;
    let broker = broker_requiring(Some(BROKER_TOKEN), &upstream).await;
    let mut request = reqwest::Client::new()
        .post(egress_url(&broker, &upstream))
        .body("{}");
    if let Some((header, value)) = presented {
        request = request.header(header, value);
    }

    let response = request.send().await.unwrap();

    assert_eq!(response.status(), status);
    let reached = usize::from(status == 200);
    assert_eq!(upstream.hits(), reached);
    assert_eq!(broker.usage(AGENT).requests, reached as u64);
}

#[rstest]
#[case::unset(None)]
#[case::empty(Some(""))]
#[tokio::test]
async fn an_unset_or_empty_broker_token_means_no_auth(#[case] token: Option<&str>) {
    let upstream = RecordingUpstream::start(Reply::new("text/plain", "ok")).await;
    let broker = broker_requiring(token, &upstream).await;

    let response = reqwest::Client::new()
        .post(egress_url(&broker, &upstream))
        .body("{}")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 200);
    assert_eq!(upstream.hits(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn unauthenticated_requests_never_reach_the_upstream_under_concurrent_load() {
    let upstream = RecordingUpstream::start(Reply::new("text/plain", "ok")).await;
    let broker = broker_requiring(Some(BROKER_TOKEN), &upstream).await;
    let url = egress_url(&broker, &upstream);
    let client = reqwest::Client::new();

    let senders: Vec<_> = (0..BURST)
        .map(|i| {
            let with_token = i % 2 == 0;
            let mut request = client.post(&url).body("{}");
            if with_token {
                request = request.header("authorization", format!("Bearer {BROKER_TOKEN}"));
            }
            tokio::spawn(async move {
                let response = request.send().await.unwrap();
                let status = response.status().as_u16();
                let _ = response.bytes().await;
                (with_token, status)
            })
        })
        .collect();
    let mut outcomes = Vec::new();
    for sender in senders {
        outcomes.push(sender.await.unwrap());
    }

    for (with_token, status) in &outcomes {
        assert_eq!(
            *status,
            if *with_token { 200 } else { 401 },
            "with token: {with_token}"
        );
    }
    assert_eq!(
        upstream.hits(),
        BURST / 2,
        "an unauthenticated request reached the upstream"
    );
    assert!(
        upstream
            .received()
            .iter()
            .all(|r| r.header_values("authorization").is_empty()),
        "the broker token was forwarded"
    );
}
