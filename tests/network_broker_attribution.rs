//! Which agent a request comes from (src/network/broker/attribution.rs):
//! the policy table keyed by source address, the wait for an agent that is
//! still starting, and the `unmetered` entries a registration splits.

mod common {
    pub mod generated_hosts;
    pub mod network;
    pub mod upstreams;
}

use common::generated_hosts::{config, host_with_port};
use common::network::{
    AGENT, BrokerFiles, LOOPBACK_ANY_PORT, loopback_policy, serve_broker, upstream_host,
};
use common::upstreams::{RecordingUpstream, Reply};
use proptest::prelude::*;
use qontain::network::broker::{AgentPolicy, EgressBroker, UNKNOWN_AGENT, egress_host};
use qontain::spec::credentials::split_unmetered;
use qontain::state::events::EventKind;
use rstest::rstest;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

const OTHER_AGENT: &str = "impostor";
/// Addresses no test client sends from.
const FOREIGN_IP: &str = "10.9.9.9";
const MOVED_IP: &str = "10.9.9.10";
/// How long a simulated agent start takes before it registers or gives up.
const START_DELAY: Duration = Duration::from_millis(300);
/// Well under the broker's registration grace (5 s), so a wait that ends
/// before it ended because nothing was pending any more.
const ABANDONED_WAIT_LIMIT: Duration = Duration::from_secs(2);
/// A refusal that does not wait at all comes back well within this.
const IMMEDIATE: Duration = Duration::from_secs(1);

fn ok_reply() -> Reply {
    Reply::new("text/plain", "ok")
}

async fn post(url: &str) -> (u16, String) {
    let response = reqwest::Client::new()
        .post(url)
        .body("{}")
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    (status, response.text().await.unwrap())
}

/// Serve an already configured broker; its egress URL for `upstream`.
async fn serve_with(broker: EgressBroker, upstream: &RecordingUpstream) -> String {
    let addr = serve_broker(broker).await;
    format!(
        "http://{addr}/egress/{}/v1/messages",
        upstream_host(upstream.addr)
    )
}

fn assert_refused_as_unknown_source(
    (status, body): (u16, String),
    upstream: &RecordingUpstream,
    files: &BrokerFiles,
) {
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("unknown source"), "{body}");
    assert_eq!(
        upstream.hits(),
        0,
        "an unattributed request reached the upstream"
    );
    let denied = files.events().pop().expect("the denial is recorded");
    assert_eq!(denied.kind, EventKind::EgressDenied);
    assert_eq!(denied.agent, UNKNOWN_AGENT);
    assert_eq!(denied.detail["reason"], "unknown_source");
}

#[tokio::test]
async fn a_request_from_an_address_no_agent_is_registered_for_is_refused() {
    let upstream = RecordingUpstream::start(ok_reply()).await;
    let files = BrokerFiles::new();
    let url = serve_with(files.broker().await, &upstream).await;

    assert_refused_as_unknown_source(post(&url).await, &upstream, &files);
}

#[tokio::test]
async fn an_unregistered_agent_s_requests_are_refused() {
    let upstream = RecordingUpstream::start(ok_reply()).await;
    let files = BrokerFiles::new();
    let broker = files.broker().await;
    broker
        .try_register(loopback_policy(AGENT, &[upstream_host(upstream.addr)]))
        .await
        .unwrap();
    broker.unregister(AGENT).await;
    let url = serve_with(broker, &upstream).await;

    assert_refused_as_unknown_source(post(&url).await, &upstream, &files);
}

#[tokio::test]
async fn re_registering_an_agent_stops_attributing_its_previous_addresses() {
    let upstream = RecordingUpstream::start(ok_reply()).await;
    let files = BrokerFiles::new();
    let broker = files.broker().await;
    let mut first = loopback_policy(AGENT, &[upstream_host(upstream.addr)]);
    first.source_ips.push(FOREIGN_IP.into());
    broker.try_register(first.clone()).await.unwrap();
    let mut moved = first;
    moved.source_ips = vec![MOVED_IP.into()];
    broker.try_register(moved).await.unwrap();
    let url = serve_with(broker, &upstream).await;

    assert_refused_as_unknown_source(post(&url).await, &upstream, &files);
}

#[tokio::test]
async fn an_address_cannot_be_attributed_to_a_second_agent() {
    let upstream = RecordingUpstream::start(ok_reply()).await;
    let files = BrokerFiles::new();
    let broker = files.broker().await;
    let policy = loopback_policy(AGENT, &[upstream_host(upstream.addr)]);
    broker.try_register(policy.clone()).await.unwrap();

    let err = broker
        .try_register(AgentPolicy {
            agent_name: OTHER_AGENT.into(),
            ..policy
        })
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains(&format!("already attributed to agent '{AGENT}'")),
        "{err}"
    );

    let url = serve_with(broker, &upstream).await;
    let (status, body) = post(&url).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(upstream.hits(), 1);
    assert_eq!(files.usage(AGENT).requests, 1);
    assert_eq!(files.usage(OTHER_AGENT).requests, 0);
}

#[tokio::test]
async fn the_label_for_unattributed_requests_cannot_name_an_agent() {
    let files = BrokerFiles::new();
    let broker = files.broker().await;
    let mut policy = loopback_policy(UNKNOWN_AGENT, &[]);
    policy.source_ips = vec![FOREIGN_IP.into()];

    let err = broker.try_register(policy).await.unwrap_err();

    assert!(err.to_string().contains("reserved"), "{err}");
}

/// A broker shared with the tasks that register agents on it while it
/// serves; its address.
async fn shared_broker(files: &BrokerFiles) -> (Arc<EgressBroker>, SocketAddr) {
    let broker = Arc::new(files.broker().await);
    let (addr, bound) = broker.bind(LOOPBACK_ANY_PORT).await.unwrap();
    tokio::spawn(bound.serve());
    (broker, addr)
}

/// A policy with no allowed hosts, so an attributed egress request is
/// refused by the allowlist rather than as an unknown source.
fn late_policy() -> AgentPolicy {
    loopback_policy(AGENT, &[])
}

#[rstest]
#[case::before_any_start(false, "/egress/evil.example.com/x")]
#[case::after_a_start_ended(true, "/tools/x")]
#[tokio::test]
async fn with_no_start_pending_an_unknown_address_is_refused_at_once(
    #[case] after_a_start: bool,
    #[case] path: &str,
) {
    let files = BrokerFiles::new();
    let (broker, addr) = shared_broker(&files).await;
    if after_a_start {
        let guard = broker.expect_registration();
        broker.try_register(late_policy()).await.unwrap();
        drop(guard);
        broker.unregister(AGENT).await;
    }

    let started = Instant::now();
    let (status, body) = post(&format!("http://{addr}{path}")).await;

    assert_eq!(status, 403, "{body}");
    assert!(body.contains("unknown source"), "{body}");
    assert!(
        started.elapsed() < IMMEDIATE,
        "waited {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_request_during_an_agent_start_waits_for_its_policy() {
    let files = BrokerFiles::new();
    let (broker, addr) = shared_broker(&files).await;
    let guard = broker.expect_registration();
    let starting = broker.clone();
    tokio::spawn(async move {
        tokio::time::sleep(START_DELAY).await;
        starting.try_register(late_policy()).await.unwrap();
        drop(guard);
    });

    let (status, body) = post(&format!("http://{addr}/egress/evil.example.com/x")).await;

    assert_eq!(status, 403, "{body}");
    assert!(
        body.contains("allowlist"),
        "attributed to the started agent: {body}"
    );
    let denied = files.events().pop().expect("the denial is recorded");
    assert_eq!(denied.agent, AGENT);
}

#[tokio::test]
async fn a_start_that_fails_ends_the_wait_as_soon_as_its_guard_drops() {
    let files = BrokerFiles::new();
    let (broker, addr) = shared_broker(&files).await;
    let guard = broker.expect_registration();
    let started = Instant::now();
    tokio::spawn(async move {
        tokio::time::sleep(START_DELAY).await;
        drop(guard);
    });

    let (status, body) = post(&format!("http://{addr}/egress/example.com/x")).await;
    let waited = started.elapsed();

    assert_eq!(status, 403, "{body}");
    assert!(body.contains("unknown source"), "{body}");
    assert!(waited >= START_DELAY, "did not wait: {waited:?}");
    assert!(
        waited < ABANDONED_WAIT_LIMIT,
        "kept waiting after the start was abandoned: {waited:?}"
    );
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn unmetered_entries_split_into_a_normalized_host_and_prefix(
        host in host_with_port(),
        scheme in prop_oneof![Just(""), Just("https://"), Just("http://")],
        prefix in prop::collection::vec("[a-z0-9]{1,6}", 0..4),
    ) {
        let entry = if prefix.is_empty() {
            format!("{scheme}{host}")
        } else {
            format!("{scheme}{host}/{}", prefix.join("/"))
        };
        let (h, p) = split_unmetered(&entry).unwrap();
        prop_assert_eq!(Some(h), egress_host(&host));
        prop_assert_eq!(p, prefix.join("/"));
    }
}
