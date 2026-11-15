//! Which addresses egress may connect to
//! (src/network/broker/destination.rs): a real (TLS) broker never connects
//! to private, loopback or link-local addresses for an agent, whether the
//! host is a name that resolves there or an IP literal, in any form the URL
//! parser reads as one.

mod common {
    pub mod network;
    pub mod upstreams;
}

use common::network::{AGENT, BrokerFiles, loopback_policy, serve_broker, upstream_host};
use common::upstreams::{RecordingUpstream, Reply};
use qontain::network::broker::EgressBroker;
use qontain::state::events::EventKind;
use qontain::state::usage::UsageStore;
use rstest::rstest;

/// Replaced by the `host:port` of a live loopback upstream.
const LIVE_UPSTREAM: &str = "{upstream}";

#[rstest]
#[case::name_resolving_to_loopback("localhost")]
#[case::loopback_literal("127.0.0.1")]
#[case::live_loopback_upstream(LIVE_UPSTREAM)]
#[case::instance_metadata("169.254.169.254")]
#[case::private_network("10.0.0.7:8080")]
#[case::shortened_loopback("127.1")]
#[case::hexadecimal_loopback("0x7f.0.0.1")]
#[case::loopback_as_one_number("2130706433")]
#[case::octal_instance_metadata("0251.0376.0251.0376")]
#[tokio::test]
async fn egress_to_a_private_address_is_refused_before_connecting(#[case] host: &str) {
    let upstream = RecordingUpstream::start(Reply::new("text/plain", "ok")).await;
    let host = host.replace(LIVE_UPSTREAM, &upstream_host(upstream.addr));
    let files = BrokerFiles::new();
    let broker = EgressBroker::new(UsageStore::with_path(files.usage_path.clone()).unwrap());
    broker
        .attach_event_log(std::sync::Arc::new(
            qontain::state::events::EventLog::create_at("test-run", files.events_path.clone())
                .unwrap(),
        ))
        .await;
    broker
        .try_register(loopback_policy(AGENT, std::slice::from_ref(&host)))
        .await
        .unwrap();
    let addr = serve_broker(broker).await;

    let response = reqwest::Client::new()
        .get(format!("http://{addr}/egress/{host}/latest/meta-data"))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 403);
    let body = response.text().await.unwrap();
    assert!(body.contains("address"), "{body}");
    assert_eq!(
        upstream.hits(),
        0,
        "the broker connected to a loopback upstream"
    );
    let denied = files.events().pop().expect("the denial is recorded");
    assert_eq!(denied.kind, EventKind::EgressDenied);
    assert_eq!(denied.detail["reason"], "private_address");
}
