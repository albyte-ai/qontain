//! Signed wire deliveries: the receiving agent's SDK accepts a message the
//! broker delivered along a wire, and refuses a local process that posts
//! straight to the agent's port claiming a sender.

mod common {
    pub mod network;
}

use common::network::{AGENT, BrokerFiles, LOOPBACK_IP, loopback_policy, serve_broker};
use qontain::network::broker::wire_auth::{CHANNEL_HEADER, SOURCE_HEADER};
use qontain::network::broker::{Wire, WireKey};
use std::sync::{Arc, Mutex};

const CHANNEL: &str = "findings";
const RECEIVER: &str = "writer";

#[tokio::test]
async fn a_delivery_through_the_broker_is_accepted_and_a_direct_post_claiming_a_sender_is_refused()
{
    let key = WireKey::generate().unwrap();
    let received = Arc::new(Mutex::new(Vec::new()));
    let seen = received.clone();
    let receiver = qontain_sdk::AgentBuilder::new(RECEIVER)
        .port(0)
        .wire_key(key.expose())
        .channel(CHANNEL, move |message, source| {
            seen.lock().unwrap().push((message, source));
            async move { serde_json::json!({"ack": true}) }
        })
        .build()
        .bind()
        .await
        .unwrap();
    let receiver_addr = receiver.local_addr();
    tokio::spawn(receiver.serve());

    let files = BrokerFiles::new();
    let broker = files.broker().await;
    broker
        .try_register(loopback_policy(AGENT, &[]))
        .await
        .unwrap();
    broker
        .try_add_wire(Wire {
            from_agent: AGENT.into(),
            channel: CHANNEL.into(),
            to_agent: RECEIVER.into(),
            to_addr: format!("{LOOPBACK_IP}:{}", receiver_addr.port()),
            schema: None,
            key: key.clone(),
        })
        .await
        .unwrap();
    let broker = serve_broker(broker).await;
    let client = reqwest::Client::new();

    let delivered = client
        .post(format!("http://{broker}/channels/{CHANNEL}"))
        .body(r#"{"topic":"t"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(delivered.status(), 200);
    assert_eq!(
        delivered.json::<serde_json::Value>().await.unwrap(),
        serde_json::json!({"ack": true})
    );
    assert_eq!(
        *received.lock().unwrap(),
        vec![(serde_json::json!({"topic": "t"}), Some(AGENT.to_string()))]
    );

    let forged = client
        .post(format!(
            "http://{LOOPBACK_IP}:{}/channels/{CHANNEL}",
            receiver_addr.port()
        ))
        .header(SOURCE_HEADER, AGENT)
        .header(CHANNEL_HEADER, CHANNEL)
        .body(r#"{"topic":"forged"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(forged.status(), 401);
    assert_eq!(
        received.lock().unwrap().len(),
        1,
        "the forged message reached the handler"
    );
}
