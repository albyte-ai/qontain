//! Serving an agent's ports: request handlers, wire channel receivers and
//! the health check qontain probes.

use crate::wire::{WIRE_KEY_ENV, WireVerifier};
use anyhow::{Result, bail};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, Method, StatusCode, header::CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;

pub use crate::wire::SOURCE_HEADER;

pub const HEALTH_PATH: &str = "/health";
/// Larger request bodies are refused with 413.
pub const MAX_BODY_BYTES: usize = 8 << 20;
/// The port an agent listens on unless [`AgentBuilder::port`] says otherwise.
pub const DEFAULT_PORT: u16 = 8080;
/// All interfaces: the broker reaches the agent from outside its sandbox.
pub const DEFAULT_HOST: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
const HEALTH_REPLY: &str = "ok";
const CHANNEL_PREFIX: &str = "/channels/";
/// The `type` of every error body an agent sends.
const ERROR_TYPE: &str = "agent_error";

/// A handler failure: the status and message the caller receives, as
/// `{"error": {"type": "agent_error", "message": ...}}`. A status that is
/// not an HTTP status (outside 100..=999) is sent as 500.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentError {
    pub status: u16,
    pub message: String,
}

impl AgentError {
    /// Reply `status` with `message`.
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    /// Reply 400 with `message`.
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(400, message)
    }
}

impl std::fmt::Display for AgentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (HTTP {})", self.message, self.status)
    }
}

impl std::error::Error for AgentError {}

/// What a handler can return: bytes, text or JSON (`null` and `()` reply
/// 204), or a `Result` of those with an [`AgentError`].
pub trait IntoReply {
    fn into_reply(self) -> Response;
}

impl IntoReply for Vec<u8> {
    fn into_reply(self) -> Response {
        (
            StatusCode::OK,
            [(CONTENT_TYPE, "application/octet-stream")],
            self,
        )
            .into_response()
    }
}

impl IntoReply for String {
    fn into_reply(self) -> Response {
        (
            StatusCode::OK,
            [(CONTENT_TYPE, "text/plain; charset=utf-8")],
            self,
        )
            .into_response()
    }
}

impl IntoReply for Value {
    fn into_reply(self) -> Response {
        match self {
            Value::Null => StatusCode::NO_CONTENT.into_response(),
            value => (StatusCode::OK, axum::Json(value)).into_response(),
        }
    }
}

impl IntoReply for () {
    fn into_reply(self) -> Response {
        StatusCode::NO_CONTENT.into_response()
    }
}

impl IntoReply for AgentError {
    fn into_reply(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = json!({"error": {"type": ERROR_TYPE, "message": self.message}});
        (status, axum::Json(body)).into_response()
    }
}

impl<T: IntoReply> IntoReply for Result<T, AgentError> {
    fn into_reply(self) -> Response {
        match self {
            Ok(reply) => reply.into_reply(),
            Err(error) => error.into_reply(),
        }
    }
}

/// A registered handler: the request body and, for a channel, the sender.
type Handler = Arc<
    dyn Fn(Bytes, Option<String>) -> Pin<Box<dyn Future<Output = Response> + Send>> + Send + Sync,
>;

struct Route {
    path: String,
    /// Channel deliveries must be signed by the broker; plain handlers not.
    signed: bool,
    handler: Handler,
}

/// What a route's request handler needs.
#[derive(Clone)]
struct RouteState {
    path: String,
    handler: Handler,
    verifier: Option<Arc<WireVerifier>>,
}

/// An agent's server, ready to [`bind`](Agent::bind); made by [`AgentBuilder`].
pub struct Agent {
    pub name: String,
    pub port: u16,
    host: IpAddr,
    routes: Vec<Route>,
    verifier: Arc<WireVerifier>,
}

/// Declares an agent's handlers and channels.
pub struct AgentBuilder {
    name: String,
    port: u16,
    host: IpAddr,
    routes: Vec<Route>,
    wire_key: Option<String>,
}

impl AgentBuilder {
    /// An agent named `name` with no handlers yet.
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            port: DEFAULT_PORT,
            host: DEFAULT_HOST,
            routes: Vec::new(),
            wire_key: None,
        }
    }

    /// The key channel deliveries are verified with. Default: the
    /// `QONTAIN_WIRE_KEY` qontain sets; without one every delivery is
    /// refused with 401.
    pub fn wire_key(mut self, key: impl Into<String>) -> Self {
        self.wire_key = Some(key.into());
        self
    }

    /// The port to listen on (0 picks a free one). Default: [`DEFAULT_PORT`].
    pub fn port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// The address to listen on. Default: [`DEFAULT_HOST`].
    pub fn host(mut self, host: IpAddr) -> Self {
        self.host = host;
        self
    }

    /// Answer POST `path` with `f(body)`.
    pub fn handler<F, Fut, R>(mut self, path: &str, f: F) -> Self
    where
        F: Fn(Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoReply,
    {
        let f = Arc::new(f);
        let handler: Handler = Arc::new(move |body, _source| {
            let f = f.clone();
            Box::pin(async move { f(body.to_vec()).await.into_reply() })
        });
        self.routes.push(Route {
            path: path.to_string(),
            signed: false,
            handler,
        });
        self
    }

    /// Receive messages the broker delivers on wire channel `name`:
    /// `f(message, source_agent)`. A delivery the broker did not sign for
    /// this agent is refused with 401, a body that is not JSON with 400; an
    /// empty one arrives as `null`.
    pub fn channel<F, Fut, R>(mut self, name: &str, f: F) -> Self
    where
        F: Fn(Value, Option<String>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoReply,
    {
        let f = Arc::new(f);
        let handler: Handler = Arc::new(move |body, source| {
            let f = f.clone();
            Box::pin(async move {
                match message(&body) {
                    Ok(message) => f(message, source).await.into_reply(),
                    Err(refused) => refused.into_reply(),
                }
            })
        });
        self.routes.push(Route {
            path: format!("{CHANNEL_PREFIX}{name}"),
            signed: true,
            handler,
        });
        self
    }

    /// The agent, with its wire key read from `QONTAIN_WIRE_KEY` unless
    /// [`AgentBuilder::wire_key`] gave one.
    pub fn build(self) -> Agent {
        let key = self.wire_key.or_else(|| std::env::var(WIRE_KEY_ENV).ok());
        Agent {
            name: self.name,
            port: self.port,
            host: self.host,
            routes: self.routes,
            verifier: Arc::new(WireVerifier::new(key)),
        }
    }
}

/// A channel body as JSON; empty is `null`.
fn message(body: &[u8]) -> Result<Value, AgentError> {
    if body.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_slice(body).map_err(|_| AgentError::bad_request("message is not JSON"))
}

/// An agent listening but not yet serving.
pub struct BoundAgent {
    listener: tokio::net::TcpListener,
    router: axum::Router,
    addr: SocketAddr,
}

impl BoundAgent {
    /// The address actually bound, with the port chosen for port 0.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Serve requests until the process ends.
    pub async fn serve(self) -> Result<()> {
        tracing::info!(addr = %self.addr, "Agent listening");
        axum::serve(self.listener, self.router)
            .await
            .map_err(anyhow::Error::from)
    }
}

impl Agent {
    /// `axum::Router::route` panics on a path without a leading slash or a
    /// duplicate, so report those as errors first.
    fn validate_routes(&self) -> Result<()> {
        let mut seen = HashSet::new();
        for route in &self.routes {
            let path = route.path.as_str();
            if !path.starts_with('/') {
                bail!("Handler path {path:?} must start with '/'");
            }
            if path == HEALTH_PATH {
                bail!("Handler path '{HEALTH_PATH}' is reserved for the built-in health check");
            }
            if !seen.insert(path) {
                bail!("Duplicate handler path {path:?}");
            }
        }
        Ok(())
    }

    fn router(self) -> axum::Router {
        let mut router = axum::Router::new().route(HEALTH_PATH, get(|| async { HEALTH_REPLY }));
        for route in self.routes {
            let state = RouteState {
                path: route.path.clone(),
                handler: route.handler,
                verifier: route.signed.then(|| self.verifier.clone()),
            };
            router = router.route(&route.path, post(serve_route).with_state(state));
        }
        router.layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
    }

    /// Listen on the agent's host and port (port 0 picks a free port).
    pub async fn bind(self) -> Result<BoundAgent> {
        self.validate_routes()?;
        let addr = SocketAddr::new(self.host, self.port);
        let name = self.name.clone();
        let router = self.router();
        let listener = tokio::net::TcpListener::bind(addr).await?;
        let addr = listener.local_addr()?;
        tracing::info!(%name, %addr, "Agent bound");
        Ok(BoundAgent {
            listener,
            router,
            addr,
        })
    }

    /// [`bind`](Agent::bind), then serve.
    pub async fn serve(self) -> Result<()> {
        self.bind().await?.serve().await
    }
}

/// Run a route's handler, after checking the broker's signature if the
/// route is a channel.
async fn serve_route(State(route): State<RouteState>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(verifier) = route.verifier else {
        return (route.handler)(body, None).await;
    };
    let now = crate::wire::now_secs();
    match verifier.check(Method::POST.as_str(), &route.path, &headers, &body, now) {
        Ok(sender) => (route.handler)(body, Some(sender)).await,
        Err(refused) => {
            tracing::warn!(path = %route.path, refused, "Refused a wire delivery");
            AgentError::new(StatusCode::UNAUTHORIZED.as_u16(), refused).into_reply()
        }
    }
}
