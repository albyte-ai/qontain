//! `/channels/{channel}`: agent-to-agent messages, along declared wires
//! only. The broker finds the wire whose source is the calling agent and
//! whose channel matches, checks the payload against the wire's schema, and
//! delivers it to the destination agent, signed (see `wire_auth`).

use super::{
    BrokerState, UNKNOWN_AGENT, auth, deny, deny_with_detail, read_capped, recorder_failed, relay,
    relay_failed, wire_auth,
};
use crate::network::metrics::Surface;
use crate::state::events::{EventKind, Outcome};
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, Response, StatusCode, header};
use std::net::SocketAddr;
use std::sync::Arc;

pub(super) async fn handle_channel(
    State(state): State<Arc<BrokerState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(channel): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response<Body> {
    let denied = |status, message: &str| {
        state.metrics.denied(Surface::Channel);
        deny(status, message)
    };
    if state.is_tripped() {
        return denied(
            StatusCode::SERVICE_UNAVAILABLE,
            "broker circuit breaker tripped: channels halted",
        );
    }
    if let Some(refused) = state.recorder_unavailable() {
        state.metrics.denied(Surface::Channel);
        return refused;
    }
    if let Err(response) = auth::check(state.auth_token.as_deref(), &headers) {
        state.metrics.denied(Surface::Channel);
        return *response;
    }
    let Some(policy) = state.attribution.policy_for(&peer.ip().to_string()).await else {
        state.log(
            EventKind::ChannelMessage,
            Outcome::DeniedUnknownSource,
            UNKNOWN_AGENT,
            serde_json::json!({"channel": channel, "source_ip": peer.ip().to_string()}),
        );
        return denied(
            StatusCode::FORBIDDEN,
            "unknown source: no agent registered for this address",
        );
    };
    let agent = policy.agent();

    let wire = state
        .wires
        .read()
        .await
        .get(&(agent.to_string(), channel.clone()))
        .cloned();
    let Some(wire) = wire else {
        tracing::warn!(%agent, %channel, "Channel denied: no declared wire");
        state.log(
            EventKind::ChannelMessage,
            Outcome::DeniedNoWire,
            agent,
            serde_json::json!({"channel": channel}),
        );
        return denied(
            StatusCode::FORBIDDEN,
            "no declared wire for this agent and channel",
        );
    };

    if let Some(schema) = &wire.schema {
        let parsed: serde_json::Value = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                state.log(
                    EventKind::ChannelMessage,
                    Outcome::RejectedNotJson,
                    agent,
                    serde_json::json!({
                        "channel": channel, "to_agent": wire.to_agent, "error": e.to_string(),
                    }),
                );
                return denied(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "wire declares a schema but payload is not valid JSON",
                );
            }
        };
        let violations = crate::spec::schema::validate(schema, &parsed);
        if !violations.is_empty() {
            tracing::warn!(%agent, %channel, ?violations, "Channel payload rejected by schema");
            state.metrics.denied(Surface::Channel);
            state.log(
                EventKind::ChannelMessage,
                Outcome::RejectedSchema,
                agent,
                serde_json::json!({
                    "channel": channel, "to_agent": wire.to_agent, "violations": violations,
                }),
            );
            return deny_with_detail(
                StatusCode::UNPROCESSABLE_ENTITY,
                "payload does not conform to the wire's schema",
                serde_json::json!({"violations": violations}),
            );
        }
    }

    let path = format!("/channels/{channel}");
    let url = format!("http://{}{path}", wire.to_addr);
    let bytes = body.len();
    let delivery_id = uuid::Uuid::new_v4().simple().to_string();
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let signature = wire_auth::Delivery {
        method: "POST",
        path: &path,
        sender: agent,
        channel: &channel,
        timestamp,
        id: &delivery_id,
        body: &body,
    }
    .sign(&wire.key);
    let mut request = state
        .client
        .post(&url)
        .header(wire_auth::SOURCE_HEADER, agent)
        .header(wire_auth::CHANNEL_HEADER, &channel)
        .header(wire_auth::TIMESTAMP_HEADER, timestamp.to_string())
        .header(wire_auth::DELIVERY_HEADER, &delivery_id)
        .header(wire_auth::SIGNATURE_HEADER, signature)
        .body(body);
    if let Some(ct) = headers.get(header::CONTENT_TYPE) {
        request = request.header(header::CONTENT_TYPE, ct);
    }
    let delivery_failed = |error: &dyn std::fmt::Display| {
        tracing::error!(%agent, %url, %error, "Channel delivery failed");
        state.metrics.upstream_error(Surface::Channel);
        state.log(
            EventKind::ChannelMessage,
            Outcome::DeliveryFailed,
            agent,
            serde_json::json!({"channel": channel, "to_agent": wire.to_agent, "bytes": bytes}),
        );
    };
    let response = match request.send().await {
        Ok(r) => r,
        Err(e) => {
            delivery_failed(&e);
            return deny(StatusCode::BAD_GATEWAY, "channel delivery failed");
        }
    };
    let status = response.status();
    let content_type = response.headers().get(header::CONTENT_TYPE).cloned();
    let reply = match read_capped(response, state.max_body_bytes).await {
        Ok(b) => b,
        Err(e) => {
            delivery_failed(&e);
            return relay_failed(&e, "destination agent");
        }
    };

    state.metrics.admitted(Surface::Channel);
    if !state.log(
        EventKind::ChannelMessage,
        Outcome::Ok,
        agent,
        serde_json::json!({
            "channel": channel, "to_agent": wire.to_agent, "bytes": bytes, "status": status.as_u16(),
        }),
    ) {
        return recorder_failed();
    }
    relay(status, content_type, reply)
}
