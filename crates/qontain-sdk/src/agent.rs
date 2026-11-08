use anyhow::Result;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode, header::CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

pub const HEALTH_PATH: &str = "/health";
pub use crate::wire::SOURCE_HEADER;
use crate::wire::{WIRE_KEY_ENV, WireVerifier};
/// Larger request bodies are refused with 413.
pub const MAX_BODY_BYTES: usize = 8 << 20;

/// A handler failure: the status and message the caller receives, as
/// `{"error": {"type": "agent_error", "message": ...}}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentError {
    pub status: u16,
    pub message: String,
}

impl AgentError {
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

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
        let body = json!({"error": {"type": "agent_error", "message": self.message}});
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

type Route = Arc<
    dyn Fn(Bytes, Option<String>) -> Pin<Box<dyn Future<Output = Response> + Send>> + Send + Sync,
>;

/// A handler path, whether its deliveries must be signed (channels), and
/// the handler.
type RouteEntry = (String, bool, Route);

type RouteState = (Route, Option<Arc<WireVerifier>>, String);

pub struct Agent {
    pub name: String,
    pub port: u16,
    routes: Vec<RouteEntry>,
    verifier: Arc<WireVerifier>,
}

pub struct AgentBuilder {
    name: String,
    port: u16,
    routes: Vec<RouteEntry>,
    wire_key: Option<String>,
}

impl AgentBuilder {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            port: 8080,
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

    pub fn port(mut self, port: u16) -> Self {
        self.port = port;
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
        let route: Route = Arc::new(move |body, _source| {
            let f = f.clone();
            Box::pin(async move { f(body.to_vec()).await.into_reply() })
        });
        self.routes.push((path.to_string(), false, route));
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
        let route: Route = Arc::new(move |body, source| {
            let f = f.clone();
            Box::pin(async move {
                let message = if body.is_empty() {
                    Value::Null
                } else {
                    match serde_json::from_slice(&body) {
                        Ok(message) => message,
                        Err(_) => {
                            return AgentError::bad_request("message is not JSON").into_reply();
                        }
                    }
                };
                f(message, source).await.into_reply()
            })
        });
        self.routes.push((format!("/channels/{name}"), true, route));
        self
    }

    pub fn build(self) -> Agent {
        let key = self.wire_key.or_else(|| std::env::var(WIRE_KEY_ENV).ok());
        Agent {
            name: self.name,
            port: self.port,
            routes: self.routes,
            verifier: Arc::new(WireVerifier::new(key)),
        }
    }
}

/// An agent listening but not yet serving.
pub struct BoundAgent {
    listener: tokio::net::TcpListener,
    router: axum::Router,
    addr: SocketAddr,
}

impl BoundAgent {
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub async fn serve(self) -> Result<()> {
        tracing::info!(addr = %self.addr, "Agent listening");
        axum::serve(self.listener, self.router).await?;
        Ok(())
    }
}

impl Agent {
    /// `axum::Router::route` panics on a path without a leading slash or a
    /// duplicate, so report those as errors first.
    fn validate_routes(&self) -> Result<()> {
        let mut seen = std::collections::HashSet::new();
        for (path, _, _) in &self.routes {
            if !path.starts_with('/') {
                anyhow::bail!("Handler path {:?} must start with '/'", path);
            }
            if path == HEALTH_PATH {
                anyhow::bail!("Handler path '/health' is reserved for the built-in health check");
            }
            if !seen.insert(path.as_str()) {
                anyhow::bail!("Duplicate handler path {:?}", path);
            }
        }
        Ok(())
    }

    /// Listen on `0.0.0.0:{port}` (port 0 picks a free port).
    pub async fn bind(self) -> Result<BoundAgent> {
        self.validate_routes()?;
        let mut router = axum::Router::new().route(HEALTH_PATH, get(|| async { "ok" }));
        for (path, signed, route) in self.routes {
            let state: RouteState = (route, signed.then(|| self.verifier.clone()), path.clone());
            router = router.route(
                &path,
                post(
                    |State((route, verifier, path)): State<RouteState>,
                     headers: HeaderMap,
                     body: Bytes| async move {
                        let Some(verifier) = verifier else {
                            return route(body, None).await;
                        };
                        let now = crate::wire::now_secs();
                        match verifier.check("POST", &path, &headers, &body, now) {
                            Ok(sender) => route(body, Some(sender)).await,
                            Err(refused) => {
                                tracing::warn!(%path, refused, "Refused a wire delivery");
                                AgentError::new(401, refused).into_reply()
                            }
                        }
                    },
                )
                .with_state(state),
            );
        }
        let router = router.layer(DefaultBodyLimit::max(MAX_BODY_BYTES));
        let listener =
            tokio::net::TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], self.port))).await?;
        let addr = listener.local_addr()?;
        tracing::info!(name = %self.name, %addr, "Agent bound");
        Ok(BoundAgent {
            listener,
            router,
            addr,
        })
    }

    pub async fn serve(self) -> Result<()> {
        self.bind().await?.serve().await
    }
}
