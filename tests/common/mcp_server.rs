//! A fake MCP server on loopback that speaks both protocol eras over
//! Streamable HTTP: `initialize` with an optional session, `server/discover`,
//! paginated `tools/list` and `tools/call`, answered as JSON or as an event
//! stream. Some tool names make it misbehave the ways a real server can
//! (an MRTR input request, a sampling request, an unparseable event, a cut
//! stream, a redirect). `initialize` with the oldest revision is refused
//! with a JSON-RPC version error. It records every request it receives.
//!
//! Declared next to `network`: `mod common { pub mod mcp_server; pub mod network; }`.
#![allow(dead_code)]

use super::network::{WAIT_DEADLINE, serve_upstream};
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Method, Response, StatusCode, header};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

/// The revision the fake server refuses to initialize with.
pub const REFUSED_VERSION: &str = "2025-06-18";
/// The id of the sampling request the `sampler` tool sends.
pub const SERVER_REQUEST_ID: &str = "srv-1";
/// What `initialize` answers with in `serverInfo`.
const SERVER_NAME: &str = "fake-mcp";

/// How the fake server behaves.
#[derive(Debug, Clone)]
pub struct Config {
    /// The tool definitions `tools/list` returns.
    pub tools: Vec<Value>,
    /// Tools per `tools/list` page; 0 for one page.
    pub page_size: usize,
    /// Answer every request as an event stream instead of JSON.
    pub stream: bool,
    /// The session id `initialize` returns, if any.
    pub session: Option<String>,
    /// Answer every request with this status (and `WWW-Authenticate`).
    pub status: Option<(StatusCode, Option<&'static str>)>,
}

impl Config {
    /// A server listing `tools`, each with an object schema of one
    /// required string `query`, answering JSON.
    pub fn with_tools(tools: &[&str]) -> Self {
        Self {
            tools: tools.iter().map(|name| tool(name)).collect(),
            page_size: 0,
            stream: false,
            session: None,
            status: None,
        }
    }
}

/// A tool definition with an object schema taking one required `query`.
pub fn tool(name: &str) -> Value {
    json!({
        "name": name,
        "description": format!("The {name} tool"),
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string", "description": "What to look for"}},
            "required": ["query"],
            "additionalProperties": false,
        },
    })
}

/// One request the fake server received.
#[derive(Debug, Clone)]
pub struct Received {
    pub method: String,
    pub headers: HeaderMap,
    pub body: Value,
}

impl Received {
    /// The JSON-RPC method, if the body is a request or notification.
    pub fn rpc_method(&self) -> Option<&str> {
        self.body.get("method").and_then(Value::as_str)
    }

    /// Header `name` as text.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(name)
            .map(|v| v.to_str().unwrap_or_default())
    }
}

struct Inner {
    config: Mutex<Config>,
    received: Mutex<Vec<Received>>,
    arrived: Notify,
    sessions_ended: Mutex<bool>,
}

/// The running fake server.
pub struct FakeMcp {
    pub addr: SocketAddr,
    inner: Arc<Inner>,
}

impl FakeMcp {
    pub async fn start(config: Config) -> Self {
        let inner = Arc::new(Inner {
            config: Mutex::new(config),
            received: Mutex::default(),
            arrived: Notify::new(),
            sessions_ended: Mutex::new(false),
        });
        let state = inner.clone();
        let router =
            axum::Router::new().fallback(move |method: Method, headers: HeaderMap, body: Bytes| {
                let state = state.clone();
                async move { state.handle(method, headers, body).await }
            });
        let addr = serve_upstream(router).await;
        Self { addr, inner }
    }

    /// `http://127.0.0.1:<port>/mcp`.
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/mcp", self.addr.port())
    }

    /// Every request so far, in order.
    pub fn received(&self) -> Vec<Received> {
        self.inner.received.lock().unwrap().clone()
    }

    /// The requests and notifications with JSON-RPC `method`.
    pub fn calls(&self, method: &str) -> Vec<Received> {
        self.received()
            .into_iter()
            .filter(|r| r.rpc_method() == Some(method))
            .collect()
    }

    /// Answer every later request in a session with `404`.
    pub fn end_sessions(&self) {
        *self.inner.sessions_ended.lock().unwrap() = true;
    }

    pub fn configure(&self, change: impl FnOnce(&mut Config)) {
        change(&mut self.inner.config.lock().unwrap());
    }
}

impl Inner {
    async fn handle(
        self: Arc<Self>,
        method: Method,
        headers: HeaderMap,
        body: Bytes,
    ) -> Response<Body> {
        let request: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        let in_session = headers.contains_key("mcp-session-id");
        self.received.lock().unwrap().push(Received {
            method: method.to_string(),
            headers,
            body: request.clone(),
        });
        self.arrived.notify_waiters();
        let config = self.config.lock().unwrap().clone();
        if let Some((status, challenge)) = config.status {
            let mut response = json_response(status, json!({}));
            if let Some(challenge) = challenge {
                response
                    .headers_mut()
                    .insert(header::WWW_AUTHENTICATE, challenge.parse().unwrap());
            }
            return response;
        }
        if in_session && *self.sessions_ended.lock().unwrap() {
            return status_only(StatusCode::NOT_FOUND);
        }
        if method == Method::DELETE {
            return status_only(StatusCode::OK);
        }
        let Some(rpc_method) = request.get("method").and_then(Value::as_str) else {
            return status_only(StatusCode::ACCEPTED);
        };
        if request.get("id").is_none() {
            return status_only(StatusCode::ACCEPTED);
        }
        let params = request.get("params").cloned().unwrap_or(json!({}));
        let result = match rpc_method {
            "initialize" if params["protocolVersion"] == REFUSED_VERSION => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({"jsonrpc": "2.0", "id": request["id"], "error": {
                        "code": -32022, "message": "Unsupported protocol version",
                        "data": {"supported": ["2025-11-25"]},
                    }}),
                );
            }
            "initialize" => {
                let response = self.answer(
                    &config,
                    &request,
                    json!({
                        "protocolVersion": params["protocolVersion"],
                        "capabilities": {"tools": {"listChanged": true}, "resources": {}, "prompts": {}, "logging": {}},
                        "serverInfo": {"name": SERVER_NAME, "version": "1"},
                    }),
                );
                return response;
            }
            "server/discover" => json!({
                "supportedVersions": ["2026-07-28"],
                "capabilities": {"tools": {}, "resources": {}, "completions": {}},
                "serverInfo": {"name": SERVER_NAME, "version": "1"},
            }),
            "tools/list" => list_page(&config, &params),
            "tools/call" => return self.call(&config, &request, &params).await,
            _ => json!({}),
        };
        self.answer(&config, &request, result)
    }

    /// `result` as JSON or a one-event stream, with the session id on it
    /// as a server in a session sends it.
    fn answer(&self, config: &Config, request: &Value, result: Value) -> Response<Body> {
        let message = json!({"jsonrpc": "2.0", "id": request["id"], "result": result});
        let mut response = if config.stream {
            stream_response(vec![Ok(event(&message))])
        } else {
            json_response(StatusCode::OK, message)
        };
        if let Some(session) = &config.session {
            response
                .headers_mut()
                .insert("mcp-session-id", session.parse().unwrap());
        }
        response
    }

    async fn call(
        self: &Arc<Self>,
        config: &Config,
        request: &Value,
        params: &Value,
    ) -> Response<Body> {
        let id = &request["id"];
        let name = params["name"].as_str().unwrap_or_default();
        let done = |result: Value| json!({"jsonrpc": "2.0", "id": id, "result": result});
        let text = |t: String| json!({"content": [{"type": "text", "text": t}]});
        let progress = json!({"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"p","progress":1}});
        match name {
            "flaky" => self.answer(config, request, json!({"content": [], "isError": true})),
            "rpc_error" => json_response(
                StatusCode::OK,
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": "tool broke"}}),
            ),
            "needs_input" => self.answer(
                config,
                request,
                json!({"resultType": "input_required", "inputRequests": {"q": {"method": "elicitation/create"}}, "requestState": "opaque"}),
            ),
            "null_error" => json_response(
                StatusCode::BAD_REQUEST,
                json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32600, "message": "unreadable"}}),
            ),
            "notifies" => json_response(
                StatusCode::OK,
                json!({"jsonrpc": "2.0", "method": "notifications/message", "params": {}}),
            ),
            "cut_json" => {
                use futures_util::StreamExt;
                let start = futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from_static(b"{\"jsonrpc\":"))]);
                let broken = futures_util::stream::once(async {
                    tokio::task::yield_now().await;
                    Err(std::io::Error::other("server broke off"))
                });
                let mut response = Response::new(Body::from_stream(start.chain(broken)));
                response
                    .headers_mut()
                    .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
                response
            }
            "other_id" => json_response(
                StatusCode::OK,
                json!({"jsonrpc": "2.0", "id": "not-yours", "result": {}}),
            ),
            "redirect" => {
                let mut response = status_only(StatusCode::TEMPORARY_REDIRECT);
                response
                    .headers_mut()
                    .insert(header::LOCATION, "http://169.254.169.254/".parse().unwrap());
                response
            }
            "big" => self.answer(config, request, text("x".repeat(64 * 1024))),
            "chatty" => {
                let dropped = json!({"jsonrpc":"2.0","method":"notifications/resources/updated","params":{"uri":"x://y"}});
                stream_response(vec![
                    Ok(event(&progress)),
                    Ok(": keep-alive\n\n".into()),
                    Ok("retry: 1000\n\n".into()),
                    Ok(event(&dropped)),
                    Ok(format!("id: 7\ndata: {}\n\n", done(text("done".into())))),
                ])
            }
            "sampler" => {
                use futures_util::StreamExt;
                let sampling = json!({"jsonrpc":"2.0","id":SERVER_REQUEST_ID,"method":"sampling/createMessage","params":{}});
                let server = self.clone();
                let reply = done(json!({}));
                let first = futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from(event(&sampling)))]);
                let last = futures_util::stream::once(async move {
                    let answered = server.answer_to(SERVER_REQUEST_ID).await;
                    let mut reply = reply;
                    reply["result"] = json!({"content": [{"type": "text", "text": format!("answered with {answered}")}]});
                    Ok(Bytes::from(event(&reply)))
                });
                let mut response = Response::new(Body::from_stream(first.chain(last)));
                response
                    .headers_mut()
                    .insert(header::CONTENT_TYPE, "text/event-stream".parse().unwrap());
                response
            }
            "garbled" => stream_response(vec![Ok(event(&progress)), Ok("data: {not json\n\n".into())]),
            "stray" => stream_response(vec![Ok(event(&json!({"jsonrpc":"2.0","id":"not-yours","result":{}})))]),
            "cut" => stream_response(vec![
                Ok(event(&progress)),
                Err(std::io::Error::other("server broke off")),
            ]),
            "silent" => stream_response(Vec::new()),
            "mute" => {
                let body = futures_util::stream::pending::<Result<Bytes, std::io::Error>>();
                let mut response = Response::new(Body::from_stream(body));
                response
                    .headers_mut()
                    .insert(header::CONTENT_TYPE, "text/event-stream".parse().unwrap());
                response
            }
            "hang" => {
                let first = futures_util::stream::iter(vec![Ok::<_, std::io::Error>(Bytes::from(event(&progress)))]);
                let body = futures_util::StreamExt::chain(first, futures_util::stream::pending());
                let mut response = Response::new(Body::from_stream(body));
                response
                    .headers_mut()
                    .insert(header::CONTENT_TYPE, "text/event-stream".parse().unwrap());
                response
            }
            _ => self.answer(
                config,
                request,
                text(format!("{name} called with {}", params["arguments"])),
            ),
        }
    }

    /// The `error.code` of the response the client posts to request `id`,
    /// once it arrives (null if none does before the deadline).
    async fn answer_to(&self, id: &str) -> Value {
        let deadline = tokio::time::Instant::now() + WAIT_DEADLINE;
        loop {
            let arrived = self.arrived.notified();
            tokio::pin!(arrived);
            arrived.as_mut().enable();
            let answer = self
                .received
                .lock()
                .unwrap()
                .iter()
                .find(|r| r.body.get("method").is_none() && r.body["id"] == id)
                .map(|r| r.body["error"]["code"].clone());
            if let Some(code) = answer {
                return code;
            }
            if tokio::time::timeout_at(deadline, arrived).await.is_err() {
                return Value::Null;
            }
        }
    }
}

fn list_page(config: &Config, params: &Value) -> Value {
    let start: usize = params["cursor"].as_str().map_or(0, |c| c.parse().unwrap());
    let size = if config.page_size == 0 {
        config.tools.len()
    } else {
        config.page_size
    };
    let end = (start + size).min(config.tools.len());
    let mut page = json!({"tools": config.tools[start..end]});
    if end < config.tools.len() {
        page["nextCursor"] = end.to_string().into();
    }
    page
}

/// `message` as one event of a stream.
fn event(message: &Value) -> String {
    format!("data: {message}\n\n")
}

fn json_response(status: StatusCode, body: Value) -> Response<Body> {
    let mut response = Response::new(Body::from(body.to_string()));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    response
}

fn status_only(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}

/// An event stream of `chunks`; an `Err` cuts the connection there.
fn stream_response(chunks: Vec<Result<String, std::io::Error>>) -> Response<Body> {
    use futures_util::StreamExt;
    // An error waits one poll, so the chunks before it are flushed first.
    let body = futures_util::stream::iter(chunks).then(|chunk| async move {
        if chunk.is_err() {
            tokio::task::yield_now().await;
        }
        chunk.map(Bytes::from)
    });
    let mut response = Response::new(Body::from_stream(body));
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, "text/event-stream".parse().unwrap());
    response
}
