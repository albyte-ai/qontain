//! `/channels/{channel}`: a message goes only along a wire declared for its
//! sender and channel, only when it conforms to the wire's schema, and the
//! destination's reply comes back within the body limit.

mod common {
    pub mod network;
    pub mod streaming_upstreams;
    pub mod upstreams;
}

use common::network::{AGENT, BrokerFiles, LOOPBACK_IP, RunningBroker, serve_broker};
use common::streaming_upstreams::{End, Streamed, streaming_upstream};
use common::upstreams::{RecordingUpstream, Reply, dropping_upstream};
use qontain::network::broker::{AgentPolicy, EgressBroker, UNKNOWN_AGENT, Wire, WireKey};
use qontain::state::events::{EventKind, Outcome, sha256_hex};
use rstest::rstest;
use std::net::SocketAddr;

const CHANNEL: &str = "findings";
const DESTINATION_AGENT: &str = "coder";
/// An address no test client sends from.
const OTHER_AGENT_IP: &str = "10.0.0.7";
const BODY_LIMIT: usize = 16 * 1024;
const DESTINATION_REPLY: &str = "delivered";
const MESSAGE_TYPE: &str = "application/x-findings";

fn policy_from(ip: &str) -> AgentPolicy {
    AgentPolicy {
        agent_name: AGENT.into(),
        source_ips: vec![ip.into()],
        ..Default::default()
    }
}

fn wire(channel: &str, to_agent: &str, to: SocketAddr, schema: Option<serde_json::Value>) -> Wire {
    Wire {
        from_agent: AGENT.into(),
        channel: channel.into(),
        to_agent: to_agent.into(),
        to_addr: to.to_string(),
        key: WireKey::generate().unwrap(),
        schema,
    }
}

/// A broker with `policy` registered and `wires` declared.
async fn start(
    policy: AgentPolicy,
    wires: Vec<Wire>,
    configure: impl FnOnce(EgressBroker) -> EgressBroker,
) -> RunningBroker {
    let files = BrokerFiles::new();
    let broker = configure(files.broker().await);
    broker.try_register(policy).await.unwrap();
    for wire in wires {
        broker.try_add_wire(wire).await.unwrap();
    }
    let addr = serve_broker(broker).await;
    RunningBroker { addr, files }
}

async fn send(broker: &RunningBroker, channel: &str, body: &str) -> reqwest::Response {
    reqwest::Client::new()
        .post(broker.url(&format!("/channels/{channel}")))
        .body(body.to_string())
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn a_message_on_a_declared_wire_is_delivered_relayed_and_recorded() {
    let destination = RecordingUpstream::start(Reply::new("text/plain", DESTINATION_REPLY)).await;
    let broker = start(
        policy_from(LOOPBACK_IP),
        vec![wire(CHANNEL, DESTINATION_AGENT, destination.addr, None)],
        |b| b,
    )
    .await;

    let response = reqwest::Client::new()
        .post(broker.url(&format!("/channels/{CHANNEL}")))
        .header("content-type", MESSAGE_TYPE)
        .body("market analysis complete")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["content-type"], "text/plain");
    assert_eq!(response.text().await.unwrap(), DESTINATION_REPLY);
    let received = destination.received();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].target, format!("/channels/{CHANNEL}"));
    assert_eq!(received[0].body_text(), "market analysis complete");
    assert_eq!(received[0].header_values("x-qontain-source-agent"), [AGENT]);
    assert_eq!(received[0].header_values("x-qontain-channel"), [CHANNEL]);
    assert_eq!(received[0].header_values("content-type"), [MESSAGE_TYPE]);

    let events = broker.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, EventKind::ChannelMessage);
    assert_eq!(events[0].outcome(), Some(Outcome::Ok));
    let detail = &events[0].detail;
    assert_eq!(detail["to_agent"], DESTINATION_AGENT);
    assert_eq!(detail["message_body"], "market analysis complete");
    assert_eq!(
        detail["message_sha256"],
        sha256_hex(b"market analysis complete")
    );
    assert_eq!(detail["message_truncated"], false);
}

#[rstest]
#[case::no_wire_for_the_channel(
    LOOPBACK_IP,
    "exfiltrate",
    "no declared wire",
    Outcome::DeniedNoWire,
    AGENT
)]
#[case::unregistered_source(
    OTHER_AGENT_IP,
    CHANNEL,
    "unknown source",
    Outcome::DeniedUnknownSource,
    UNKNOWN_AGENT
)]
#[tokio::test]
async fn a_message_without_a_wire_from_its_sender_is_refused_and_never_delivered(
    #[case] agent_ip: &str,
    #[case] channel: &str,
    #[case] refusal: &str,
    #[case] outcome: Outcome,
    #[case] recorded_agent: &str,
) {
    let destination = RecordingUpstream::start(Reply::new("text/plain", DESTINATION_REPLY)).await;
    let broker = start(
        policy_from(agent_ip),
        vec![wire(CHANNEL, DESTINATION_AGENT, destination.addr, None)],
        |b| b,
    )
    .await;

    let response = send(&broker, channel, "secrets").await;

    assert_eq!(response.status(), 403);
    let body = response.text().await.unwrap();
    assert!(body.contains(refusal), "{body}");
    assert_eq!(destination.hits(), 0, "the destination was reached");
    let events = broker.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, EventKind::ChannelMessage);
    assert_eq!(events[0].outcome(), Some(outcome));
    assert_eq!(events[0].agent, recorded_agent);
}

#[rstest]
#[case::conforming(
    r#"{"topic":"markets","confidence":0.9}"#,
    200,
    DESTINATION_REPLY,
    Outcome::Ok
)]
#[case::missing_a_required_field(
    r#"{"topic":"markets"}"#,
    422,
    "confidence",
    Outcome::RejectedSchema
)]
#[case::wrong_type(
    r#"{"topic":"markets","confidence":"high"}"#,
    422,
    "confidence",
    Outcome::RejectedSchema
)]
#[case::not_json("plain text", 422, "not valid JSON", Outcome::RejectedNotJson)]
#[tokio::test]
async fn a_wire_schema_lets_through_only_conforming_messages(
    #[case] message: &str,
    #[case] status: u16,
    #[case] answer_mentions: &str,
    #[case] outcome: Outcome,
) {
    let destination = RecordingUpstream::start(Reply::new("text/plain", DESTINATION_REPLY)).await;
    let schema = serde_json::json!({
        "type": "object",
        "required": ["topic", "confidence"],
        "properties": {
            "topic": {"type": "string"},
            "confidence": {"type": "number"}
        }
    });
    let broker = start(
        policy_from(LOOPBACK_IP),
        vec![wire(
            CHANNEL,
            DESTINATION_AGENT,
            destination.addr,
            Some(schema),
        )],
        |b| b,
    )
    .await;

    let response = send(&broker, CHANNEL, message).await;

    assert_eq!(response.status(), status);
    let body = response.text().await.unwrap();
    assert!(body.contains(answer_mentions), "{body}");
    let delivered: Vec<String> = destination
        .received()
        .iter()
        .map(|r| r.body_text())
        .collect();
    if outcome == Outcome::Ok {
        assert_eq!(delivered, [message]);
    } else {
        assert!(delivered.is_empty(), "a refused message was delivered");
    }
    let events = broker.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].outcome(), Some(outcome));
    if outcome == Outcome::RejectedSchema {
        let violations = events[0].detail["violations"].as_array().unwrap();
        assert!(
            violations
                .iter()
                .any(|v| v.as_str().unwrap().contains("confidence")),
            "{violations:?}"
        );
    }
}

#[tokio::test]
async fn a_destination_that_drops_the_connection_is_a_502_recorded_as_a_failed_delivery() {
    let dead = dropping_upstream().await;
    let broker = start(
        policy_from(LOOPBACK_IP),
        vec![wire(CHANNEL, DESTINATION_AGENT, dead, None)],
        |b| b,
    )
    .await;

    let response = send(&broker, CHANNEL, "x").await;

    assert_eq!(response.status(), 502);
    let events = broker.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].outcome(), Some(Outcome::DeliveryFailed));
}

/// How a destination agent replies.
#[derive(Debug, Clone, Copy)]
enum DestinationReply {
    /// With a body of this many bytes, its length declared.
    Sized(usize),
    /// With this many bytes in two chunks, no length declared.
    Streamed(usize),
    /// Broken off after the first chunk.
    BrokenOff,
}

#[rstest]
#[case::within_the_limit(DestinationReply::Sized(1000), 200, None, Outcome::Ok)]
#[case::at_the_limit(DestinationReply::Sized(BODY_LIMIT), 200, None, Outcome::Ok)]
#[case::past_the_limit(
    DestinationReply::Sized(BODY_LIMIT + 1),
    502,
    Some("size limit"),
    Outcome::DeliveryFailed
)]
#[case::streamed_to_the_limit(DestinationReply::Streamed(BODY_LIMIT), 200, None, Outcome::Ok)]
#[case::streamed_past_the_limit(
    DestinationReply::Streamed(BODY_LIMIT + 2),
    502,
    Some("size limit"),
    Outcome::DeliveryFailed
)]
#[case::broken_off(
    DestinationReply::BrokenOff,
    502,
    Some("destination agent response could not be read"),
    Outcome::DeliveryFailed
)]
#[tokio::test]
async fn only_a_whole_destination_reply_within_the_body_limit_is_relayed(
    #[case] reply: DestinationReply,
    #[case] status: u16,
    #[case] refusal: Option<&str>,
    #[case] outcome: Outcome,
) {
    let recording = match reply {
        DestinationReply::Sized(len) => {
            Some(RecordingUpstream::start(Reply::new("text/plain", "y".repeat(len))).await)
        }
        _ => None,
    };
    let destination = match (reply, &recording) {
        (_, Some(recording)) => recording.addr,
        (DestinationReply::BrokenOff, None) => {
            streaming_upstream(Streamed::ok(
                "text/plain",
                vec!["partial".into()],
                End::BrokenOff,
            ))
            .await
        }
        (DestinationReply::Streamed(len), None) => {
            streaming_upstream(Streamed::ok(
                "text/plain",
                vec!["y".repeat(len / 2); 2],
                End::Complete,
            ))
            .await
        }
        (DestinationReply::Sized(_), None) => unreachable!("a sized reply is recorded"),
    };
    let broker = start(
        policy_from(LOOPBACK_IP),
        vec![wire(CHANNEL, DESTINATION_AGENT, destination, None)],
        |b| b.with_max_body_bytes(BODY_LIMIT),
    )
    .await;

    let response = send(&broker, CHANNEL, "x").await;

    assert_eq!(response.status(), status);
    let body = response.text().await.unwrap();
    match (refusal, reply) {
        (Some(refusal), _) => assert!(body.contains(refusal), "{body}"),
        (None, DestinationReply::Sized(len) | DestinationReply::Streamed(len)) => {
            assert_eq!(body, "y".repeat(len))
        }
        (None, DestinationReply::BrokenOff) => unreachable!("a broken-off reply is refused"),
    }
    if let Some(recording) = recording {
        assert_eq!(recording.hits(), 1);
    }
    let events = broker.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].outcome(), Some(outcome));
}

#[tokio::test]
async fn a_channel_can_be_wired_to_one_destination_only() {
    let first = RecordingUpstream::start(Reply::new("text/plain", DESTINATION_REPLY)).await;
    let second = RecordingUpstream::start(Reply::new("text/plain", DESTINATION_REPLY)).await;
    let files = BrokerFiles::new();
    let broker = files.broker().await;
    broker.try_register(policy_from(LOOPBACK_IP)).await.unwrap();
    broker
        .try_add_wire(wire(CHANNEL, "b", first.addr, None))
        .await
        .unwrap();

    let err = broker
        .try_add_wire(wire(CHANNEL, "c", second.addr, None))
        .await
        .unwrap_err();

    assert!(err.to_string().contains("already wired to 'b'"), "{err}");
    let broker = RunningBroker {
        addr: serve_broker(broker).await,
        files,
    };
    assert_eq!(send(&broker, CHANNEL, "x").await.status(), 200);
    assert_eq!(first.hits(), 1);
    assert_eq!(second.hits(), 0, "the refused wire was used");
}
