//! `/channels/{channel}`: agent-to-agent messages, along declared wires
//! only. The broker finds the wire whose source is the calling agent and
//! whose channel matches, checks the payload against the wire's schema, and
//! delivers it to the destination agent, signed (see `wire_auth`).

use super::attribution::Registered;
use super::{
    BrokerState, PLAIN_SCHEME, UNKNOWN_AGENT, Wire, auth, deny, deny_with_detail, merge,
    read_capped, record_body, recorder_failed, relay, relay_failed, wire_auth,
};
use crate::network::metrics::Surface;
use crate::state::events::{EventKind, Outcome};
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, Method, Response, StatusCode, header};
use std::net::SocketAddr;
use std::sync::Arc;

/// Where a destination agent receives a channel's messages: this prefix,
/// then the channel name.
const DELIVERY_PATH_PREFIX: &str = "/channels/";

/// A refusal, already counted and recorded, to return to the agent;
/// boxed, as a response is too large to return by value in a `Result`.
type Refused = Box<Response<Body>>;

pub(super) async fn handle_channel(
    State(state): State<Arc<BrokerState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(channel): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response<Body> {
    let request = ChannelRequest {
        state: &state,
        channel: &channel,
        source_ip: peer.ip().to_string(),
    };
    request
        .handle(&headers, body)
        .await
        .unwrap_or_else(|refused| *refused)
}

/// One message on its way through the broker's checks.
struct ChannelRequest<'a> {
    state: &'a BrokerState,
    channel: &'a str,
    source_ip: String,
}

/// A message from an attributed agent.
struct Message<'a> {
    agent: &'a str,
    /// The body's fields of every event about the message.
    recorded: serde_json::Value,
}

impl ChannelRequest<'_> {
    async fn handle(&self, headers: &HeaderMap, body: Bytes) -> Result<Response<Body>, Refused> {
        self.authenticate(headers)?;
        let policy = self.attribute().await?;
        let mut recorded = serde_json::json!({});
        record_body(&mut recorded, "message", &body, policy.policy.record, None);
        let message = Message {
            agent: policy.agent(),
            recorded,
        };
        let wire = self.wire(&message).await?;
        self.check_schema(&message, &wire, &body)?;
        let bytes = body.len();
        let response = self.deliver(&message, &wire, headers, body).await?;
        let status = response.status();
        let content_type = response.headers().get(header::CONTENT_TYPE).cloned();
        let reply = match read_capped(response, self.state.max_body_bytes).await {
            Ok(reply) => reply,
            Err(e) => {
                self.delivery_failed(&message, &wire, bytes, &e);
                return Err(Box::new(relay_failed(&e, "destination agent")));
            }
        };
        self.state.metrics.admitted(Surface::Channel);
        let detail = serde_json::json!({
            "channel": self.channel, "to_agent": wire.to_agent, "bytes": bytes,
            "status": status.as_u16(),
        });
        if !self.log(&message, Outcome::Ok, detail) {
            return Err(Box::new(recorder_failed()));
        }
        Ok(relay(status, content_type, reply))
    }

    fn denied(&self, status: StatusCode, message: &str) -> Refused {
        self.state.metrics.denied(Surface::Channel);
        Box::new(deny(status, message))
    }

    /// Record a `channel_message` event with the message's body fields.
    /// False if a required recorder could not.
    fn log(&self, message: &Message, outcome: Outcome, mut detail: serde_json::Value) -> bool {
        merge(&mut detail, &message.recorded);
        self.state
            .log(EventKind::ChannelMessage, outcome, message.agent, detail)
    }

    /// Let the message past the breaker, the recorder and the broker
    /// token, which come before attribution and so record nothing.
    fn authenticate(&self, headers: &HeaderMap) -> Result<(), Refused> {
        if self.state.is_tripped() {
            return Err(self.denied(
                StatusCode::SERVICE_UNAVAILABLE,
                "broker circuit breaker tripped: channels halted",
            ));
        }
        let refused = match self.state.recorder_unavailable() {
            Some(refused) => refused,
            None => match auth::check(self.state.auth_token.as_deref(), headers) {
                Ok(_) => return Ok(()),
                Err(response) => *response,
            },
        };
        self.state.metrics.denied(Surface::Channel);
        Err(Box::new(refused))
    }

    async fn attribute(&self) -> Result<Arc<Registered>, Refused> {
        if let Some(policy) = self.state.attribution.policy_for(&self.source_ip).await {
            return Ok(policy);
        }
        self.state.log(
            EventKind::ChannelMessage,
            Outcome::DeniedUnknownSource,
            UNKNOWN_AGENT,
            serde_json::json!({"channel": self.channel, "source_ip": self.source_ip}),
        );
        Err(self.denied(
            StatusCode::FORBIDDEN,
            "unknown source: no agent registered for this address",
        ))
    }

    /// The wire declared from the sending agent on this channel.
    async fn wire(&self, message: &Message<'_>) -> Result<Wire, Refused> {
        let key = (message.agent.to_string(), self.channel.to_string());
        if let Some(wire) = self.state.wires.read().await.get(&key) {
            return Ok(wire.clone());
        }
        tracing::warn!(agent = %message.agent, channel = %self.channel, "Channel denied: no declared wire");
        self.log(
            message,
            Outcome::DeniedNoWire,
            serde_json::json!({"channel": self.channel}),
        );
        Err(self.denied(
            StatusCode::FORBIDDEN,
            "no declared wire for this agent and channel",
        ))
    }

    /// Refuse a payload that does not conform to the wire's schema, if it
    /// declares one.
    fn check_schema(&self, message: &Message, wire: &Wire, body: &[u8]) -> Result<(), Refused> {
        let Some(schema) = &wire.schema else {
            return Ok(());
        };
        let parsed: serde_json::Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                self.log(
                    message,
                    Outcome::RejectedNotJson,
                    serde_json::json!({
                        "channel": self.channel, "to_agent": wire.to_agent, "error": e.to_string(),
                    }),
                );
                return Err(self.denied(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "wire declares a schema but payload is not valid JSON",
                ));
            }
        };
        let violations = crate::spec::schema::validate(schema, &parsed);
        if violations.is_empty() {
            return Ok(());
        }
        tracing::warn!(agent = %message.agent, channel = %self.channel, ?violations, "Channel payload rejected by schema");
        self.state.metrics.denied(Surface::Channel);
        self.log(
            message,
            Outcome::RejectedSchema,
            serde_json::json!({
                "channel": self.channel, "to_agent": wire.to_agent, "violations": violations,
            }),
        );
        Err(Box::new(deny_with_detail(
            StatusCode::UNPROCESSABLE_ENTITY,
            "payload does not conform to the wire's schema",
            serde_json::json!({"violations": violations}),
        )))
    }

    /// Post the message to the destination agent, signed with the wire's
    /// key.
    async fn deliver(
        &self,
        message: &Message<'_>,
        wire: &Wire,
        headers: &HeaderMap,
        body: Bytes,
    ) -> Result<reqwest::Response, Refused> {
        let path = format!("{DELIVERY_PATH_PREFIX}{}", self.channel);
        let url = format!("{PLAIN_SCHEME}://{}{path}", wire.to_addr);
        let bytes = body.len();
        let delivery_id = uuid::Uuid::new_v4().simple().to_string();
        let timestamp = crate::state::clock::now_secs();
        let signature = wire_auth::Delivery {
            method: Method::POST.as_str(),
            path: &path,
            sender: message.agent,
            channel: self.channel,
            timestamp,
            id: &delivery_id,
            body: &body,
        }
        .sign(&wire.key);
        let mut request = self
            .state
            .client
            .post(&url)
            .header(wire_auth::SOURCE_HEADER, message.agent)
            .header(wire_auth::CHANNEL_HEADER, self.channel)
            .header(wire_auth::TIMESTAMP_HEADER, timestamp.to_string())
            .header(wire_auth::DELIVERY_HEADER, &delivery_id)
            .header(wire_auth::SIGNATURE_HEADER, signature)
            .body(body);
        if let Some(ct) = headers.get(header::CONTENT_TYPE) {
            request = request.header(header::CONTENT_TYPE, ct);
        }
        request.send().await.map_err(|e| {
            self.delivery_failed(message, wire, bytes, &e);
            Box::new(deny(StatusCode::BAD_GATEWAY, "channel delivery failed"))
        })
    }

    fn delivery_failed(
        &self,
        message: &Message,
        wire: &Wire,
        bytes: usize,
        error: &dyn std::fmt::Display,
    ) {
        tracing::error!(agent = %message.agent, channel = %self.channel, to = %wire.to_addr, %error, "Channel delivery failed");
        self.state.metrics.upstream_error(Surface::Channel);
        self.log(
            message,
            Outcome::DeliveryFailed,
            serde_json::json!({"channel": self.channel, "to_agent": wire.to_agent, "bytes": bytes}),
        );
    }
}
