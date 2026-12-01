//! Everything the broker sends an MCP server: the agent's requests, the
//! `tools/list` it fetches itself, its refusals of the server's requests
//! and the cancellation of a request the agent gave up on. Every request
//! goes to the server's configured URL only, through the broker's guarded
//! client, which follows no redirects, with the broker-held credential;
//! or, for a stdio server qontain launched, over its pipes and nowhere
//! else.

use super::super::destination::{Destinations, is_private_destination};
use super::super::{BrokerState, TLS_SCHEME, read_capped};
use super::jsonrpc::{self, Kind, Message};
use super::protocol::{self, Era, Negotiated};
use super::server::{McpServer, Target};
use super::sse;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use serde_json::Value;
use std::net::IpAddr;
use std::sync::Arc;

/// `tools/list` pages the broker reads before giving up on a server that
/// keeps returning a cursor.
const MAX_FETCHED_PAGES: usize = 32;
/// Why a request cannot reach a stdio server: it was not started (under
/// replay, say), so there are no pipes to it.
const NOT_RUNNING: &str = "the MCP server is not running";
/// The JSON-RPC ids of requests the broker makes itself start with it.
const OWN_ID_PREFIX: &str = "qontain-";

/// Why a request could not be sent.
#[derive(Debug)]
pub(super) enum SendError {
    /// The server's address is one the broker may not connect to.
    PrivateAddress,
    /// Why the request failed, without its URL.
    Failed(String),
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SendError::PrivateAddress => {
                f.write_str("the server resolves only to private, loopback or link-local addresses")
            }
            SendError::Failed(e) => f.write_str(e),
        }
    }
}

/// Why the broker could not read a server's tool list.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum FetchError {
    Unauthorized,
    Failed(String),
}

/// One server, as one request reaches it.
#[derive(Clone)]
pub(super) struct Upstream {
    pub state: Arc<BrokerState>,
    pub server: McpServer,
    pub negotiated: Negotiated,
    /// The server's own session id, in a legacy session.
    pub session: Option<String>,
}

impl Upstream {
    /// Send an agent's (rewritten) message.
    pub async fn post(
        &self,
        message: &Message,
        params: Vec<(HeaderName, HeaderValue)>,
    ) -> Result<reqwest::Response, SendError> {
        let headers =
            protocol::upstream_headers(message, &self.negotiated, self.session.as_deref(), params);
        self.send(Method::POST, headers, message.to_json().into_bytes())
            .await
    }

    /// End the legacy session.
    pub async fn delete(&self) -> Result<reqwest::Response, SendError> {
        let mut headers = HeaderMap::new();
        if let Ok(version) = HeaderValue::from_str(&self.negotiated.version) {
            headers.insert(protocol::PROTOCOL_VERSION_HEADER, version);
        }
        if let Some(session) = self.session.as_deref().and_then(|s| s.parse().ok()) {
            headers.insert(protocol::SESSION_HEADER, session);
        }
        self.send(Method::DELETE, headers, Vec::new()).await
    }

    async fn send(
        &self,
        method: Method,
        mut headers: HeaderMap,
        body: Vec<u8>,
    ) -> Result<reqwest::Response, SendError> {
        let url = match self.server.target() {
            Target::Http(url) => url.clone(),
            Target::Stdio(Some(connection)) => return connection.exchange(&method, &body).await,
            Target::Stdio(None) => return Err(SendError::Failed(NOT_RUNNING.into())),
        };
        let state = &self.state;
        let guarded = state.upstream_scheme == TLS_SCHEME;
        if guarded && !self.permits_literal() {
            return Err(SendError::PrivateAddress);
        }
        let client = match (guarded, self.server.is_private()) {
            (true, true) => state.private_client(),
            _ => &state.client,
        };
        if let Some(credential) = self.server.credential() {
            if let Some((name, value)) = credential.header_value() {
                headers.insert(name, value);
            }
            credential.sign(method.as_str(), &url, &mut headers, &body);
        }
        client
            .request(method, url)
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(|e| {
                if is_private_destination(&e) {
                    SendError::PrivateAddress
                } else {
                    SendError::Failed(e.without_url().to_string())
                }
            })
    }

    /// Whether the broker may connect to the URL's host when it is an IP
    /// address: a public one, or with `private` any but a link-local one.
    /// A name is checked by the client's resolver instead.
    fn permits_literal(&self) -> bool {
        let Ok(ip) = self.server.host().parse::<IpAddr>() else {
            return true;
        };
        if self.server.is_private() {
            Destinations::any_but_link_local().permits(ip)
        } else {
            self.state.destinations.permits(ip)
        }
    }

    /// Every page of the server's `tools/list` result, read by the broker
    /// for itself, with the agent's protocol version and session.
    pub async fn fetch_tools(&self) -> Result<Vec<Value>, FetchError> {
        let mut pages = Vec::new();
        let mut cursor: Option<String> = None;
        for page in 0..MAX_FETCHED_PAGES {
            let mut params = serde_json::Map::new();
            if let Some(cursor) = cursor.take() {
                params.insert("cursor".into(), cursor.into());
            }
            if self.negotiated.era == Era::Modern {
                params.insert(
                    "_meta".into(),
                    serde_json::json!({"io.modelcontextprotocol/protocolVersion": self.negotiated.version}),
                );
            }
            let id = format!("{OWN_ID_PREFIX}tools-list-{page}");
            let request = jsonrpc::request(&id, super::policy::TOOLS_LIST, params);
            let result = self.call(&request).await?;
            cursor = result
                .get("nextCursor")
                .and_then(Value::as_str)
                .map(String::from);
            pages.push(result);
            if cursor.is_none() {
                return Ok(pages);
            }
        }
        Err(FetchError::Failed(format!(
            "the tool list has more than {MAX_FETCHED_PAGES} pages"
        )))
    }

    /// Send a request of the broker's own and read its result.
    async fn call(&self, request: &Message) -> Result<Value, FetchError> {
        let failed = |what: &str| FetchError::Failed(what.to_string());
        let expected = Kind::Response {
            id: request.id().cloned().unwrap_or_default(),
        };
        let response = self
            .post(request, Vec::new())
            .await
            .map_err(|e| FetchError::Failed(e.to_string()))?;
        let status = response.status();
        if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
            return Err(FetchError::Unauthorized);
        }
        if !status.is_success() {
            return Err(FetchError::Failed(format!("the server answered {status}")));
        }
        let is_stream = protocol::is_event_stream(response.headers().get(header::CONTENT_TYPE));
        let body = read_capped(response, self.state.max_body_bytes)
            .await
            .map_err(|e| FetchError::Failed(e.to_string()))?;
        let answer = if is_stream {
            sse::parse_all(&body)
                .into_iter()
                .filter_map(|item| match item {
                    sse::Item::Event(event) => event.data,
                    sse::Item::Comment(_) => None,
                })
                .filter_map(|data| Message::parse(data.as_bytes()).ok())
                .find(|m| m.kind == expected)
        } else {
            Message::parse(&body).ok()
        };
        answer
            .filter(|m| m.kind == expected)
            .and_then(|m| m.result().cloned())
            .ok_or_else(|| failed("the server did not answer with a tool list"))
    }

    /// Answer a request the server sent the client with "method not found":
    /// the broker relays no server-initiated request. Whether the server
    /// took the answer.
    pub async fn refuse_server_request(&self, id: &Value, method: &str) -> bool {
        let answer = jsonrpc::error(
            id,
            super::refusal::Reason::MethodNotAllowed.code(),
            &format!("Method not found: the qontain broker does not relay {method}"),
        );
        self.notify(&answer).await
    }

    /// Tell a legacy server the agent gave up on request `id`. A modern
    /// server learns it from the closed stream. Whether a legacy server
    /// took the notice.
    pub async fn cancel(&self, id: &Value) -> bool {
        if self.negotiated.era != Era::Legacy {
            return false;
        }
        let mut params = serde_json::Map::new();
        params.insert("requestId".into(), id.clone());
        params.insert("reason".into(), "the client closed the stream".into());
        let cancelled = jsonrpc::notification("notifications/cancelled", params);
        self.notify(&cancelled).await
    }

    /// Send a message that expects no answer; whether the server took it.
    /// A failure is logged.
    async fn notify(&self, message: &Message) -> bool {
        match self.post(message, Vec::new()).await {
            Ok(response) if response.status().is_success() => true,
            Ok(response) => {
                tracing::warn!(
                    server = %self.server.name(), status = %response.status(),
                    "MCP server refused a message from the broker"
                );
                false
            }
            Err(e) => {
                tracing::warn!(
                    server = %self.server.name(), error = %e,
                    "Cannot send a message to the MCP server"
                );
                false
            }
        }
    }
}

#[cfg(test)]
mod tests;
