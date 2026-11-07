use crate::network::metering;
use crate::spec::Budget;
use crate::state::events::{self, EventLog};
use crate::state::usage::UsageStore;
use anyhow::Result;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::RwLock;

/// A declared agent-to-agent channel: messages may flow from `from_agent`'s
/// named output to `to_agent`'s endpoint. Anything not declared is denied.
#[derive(Debug, Clone)]
pub struct Wire {
    pub from_agent: String,
    pub channel: String,
    pub to_agent: String,
    /// Where the destination agent listens, e.g. "10.200.2.2:8080".
    pub to_addr: String,
    /// Optional payload contract. Non-conforming messages are rejected
    /// with 422 before delivery and recorded in the flight recorder.
    pub schema: Option<serde_json::Value>,
}

/// Per-agent egress policy registered with the broker at agent start.
#[derive(Debug, Clone)]
pub struct AgentPolicy {
    pub agent_name: String,
    /// Source IPs attributed to this agent (container IP, plus loopback in
    /// single-agent dev mode).
    pub source_ips: Vec<String>,
    /// Hostnames the agent may reach. Subdomain matching follows the same
    /// dot-boundary rule as AgentFirewall ("anthropic.com" matches
    /// "api.anthropic.com" but never "evil-anthropic.com").
    pub allowed_hosts: Vec<String>,
    pub budget: Option<Budget>,
    /// Tools this agent may invoke via the broker's /tools endpoint.
    pub tools_allowed: Vec<String>,
}

/// Cap on how much of a response body is archived in the flight recorder.
/// The full body is still relayed to the agent; we just don't let a huge
/// (or adversarial) upstream response bloat the event-log JSONL line
/// without bound. Replay of a truncated body degrades gracefully.
const MAX_RECORDED_BODY: usize = 256 * 1024;

/// Default inbound request-body ceiling (32 MB) — large enough for vision
/// and long-context LLM requests, bounded so one request can't exhaust
/// memory. Override with QONTAIN_MAX_REQUEST_BYTES.
const DEFAULT_MAX_REQUEST_BYTES: usize = 32 * 1024 * 1024;

fn max_request_bytes() -> usize {
    std::env::var("QONTAIN_MAX_REQUEST_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_MAX_REQUEST_BYTES)
}

/// Bytes of the response tail retained for usage extraction. SSE streams
/// emit their `message_delta`/usage event at the very end, so the last few
/// KB are enough to recover token counts without buffering the whole body.
const METER_TAIL: usize = 64 * 1024;

fn recorded_body_for_log(body: &[u8]) -> String {
    let slice = if body.len() > MAX_RECORDED_BODY {
        &body[..MAX_RECORDED_BODY]
    } else {
        body
    };
    String::from_utf8_lossy(slice).into_owned()
}

/// Conservative pre-flight estimate of a request's token/cost footprint,
/// used to reserve budget before the response is seen. Reads `max_tokens`
/// (Anthropic + OpenAI both use this field) as the output-token ceiling and
/// approximates input tokens from the body size (~4 bytes/token). Falls back
/// to a fixed floor when absent so an unestimatable request still consumes a
/// non-trivial reservation rather than sneaking through as ~free.
fn estimate_request_cost(body: &[u8]) -> (u64, f64) {
    const DEFAULT_MAX_OUTPUT: u64 = 4096;
    const FALLBACK_OUT_PRICE_PER_1M: f64 = 75.0; // most-expensive known tier
    const FALLBACK_IN_PRICE_PER_1M: f64 = 15.0;

    let max_output = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("max_tokens").and_then(|t| t.as_u64()))
        .unwrap_or(DEFAULT_MAX_OUTPUT);

    // Rough input-token estimate from request size.
    let est_input = (body.len() as u64) / 4;
    let est_tokens = est_input + max_output;
    let est_cost = (est_input as f64 * FALLBACK_IN_PRICE_PER_1M
        + max_output as f64 * FALLBACK_OUT_PRICE_PER_1M)
        / 1_000_000.0;
    (est_tokens, est_cost)
}

impl AgentPolicy {
    /// `host` must already be normalised by [`egress_host`].
    fn allows(&self, host: &str) -> bool {
        self.allowed_hosts
            .iter()
            .filter_map(|allowed| egress_host(allowed))
            .any(|allowed| host == allowed || host.ends_with(&format!(".{allowed}")))
    }
}

/// The `host[:port]` of an egress request, lowercased and without a trailing
/// dot, or None if it is anything but DNS-name or IPv4 characters. The value
/// arrives percent-decoded from the URL path, so without this an encoded
/// `/`, `#`, `?` or `\` could carry a different host past the allowlist.
pub fn egress_host(raw: &str) -> Option<String> {
    let lower = raw.to_ascii_lowercase();
    let (name, port) = match lower.rsplit_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (lower.as_str(), None),
    };
    let name = name.strip_suffix('.').unwrap_or(name);
    let labels_ok = !name.is_empty()
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if !labels_ok || name.len() > 253 {
        return None;
    }
    match port {
        None => Some(name.to_string()),
        Some(port) => {
            let port: u16 = port.parse().ok().filter(|p| *p > 0)?;
            Some(format!("{name}:{port}"))
        }
    }
}

/// The semantic egress gateway. Every outbound LLM/API call from every agent
/// transits this broker, which is what makes attribution, allowlisting,
/// token metering, and budget admission control possible at all.
///
/// Agents address it as `http://<broker>/egress/{host}/{path...}`; the broker
/// forwards to `https://{host}/{path...}` and relays the response. LLM SDKs
/// need no code changes — qontain injects e.g.
/// `ANTHROPIC_BASE_URL=http://<broker>/egress/api.anthropic.com`.
pub struct EgressBroker {
    policies: Arc<RwLock<HashMap<String, AgentPolicy>>>,
    wires: Arc<RwLock<Vec<Wire>>>,
    usage: Arc<UsageStore>,
    client: reqwest::Client,
    upstream_scheme: &'static str,
    events: Arc<RwLock<Option<Arc<EventLog>>>>,
    /// Replay mode: recorded egress responses served instead of upstream.
    replay: Arc<RwLock<Option<ReplayCache>>>,
    metrics: Arc<crate::network::metrics::BrokerMetrics>,
    /// Optional shared-secret bearer token. When set, egress/channels/tools
    /// require `Authorization: Bearer <token>`; health/metrics stay open.
    /// None = auth disabled (single-tenant / trusted-network default).
    auth_token: Option<Arc<String>>,
    /// Operator credential for changing the circuit breaker. Never given to
    /// agents; without it the breaker cannot be changed over HTTP.
    control_token: Option<Arc<String>>,
    /// Opt-in: also require the bearer token on `/metrics`. Off by default so
    /// Prometheus scraping works unchanged; turn on when the fleet's spend /
    /// token totals shouldn't be readable by anything that reaches the port.
    /// Only meaningful when `auth_token` is set. `/healthz` is always open.
    metrics_auth: bool,
    /// Circuit breaker: when tripped, ALL protected requests are denied with
    /// 503. Set by the aggregate cost/error breaker or a manual kill switch.
    tripped: Arc<std::sync::atomic::AtomicBool>,
    /// Agents being started whose policy is not registered yet.
    pending: Arc<std::sync::atomic::AtomicUsize>,
}

/// Recorded egress responses from a prior run, keyed per-agent in original
/// order. `qontain compose replay` re-runs a topology against these instead
/// of the live upstream — deterministic, free, offline.
pub struct ReplayCache {
    /// agent -> FIFO of recorded (status, body) egress responses.
    responses: HashMap<String, std::collections::VecDeque<(u16, String)>>,
}

impl ReplayCache {
    /// Build a replay cache from a recorded event log.
    pub fn from_events(events: &[crate::state::events::Event]) -> Self {
        let mut responses: HashMap<String, std::collections::VecDeque<(u16, String)>> =
            HashMap::new();
        for event in events {
            if event.kind != events::kind::EGRESS {
                continue;
            }
            let status = event
                .detail
                .get("status")
                .and_then(|v| v.as_u64())
                .unwrap_or(200) as u16;
            let Some(body) = event.detail.get("response_body").and_then(|v| v.as_str()) else {
                continue;
            };
            responses
                .entry(event.agent.clone())
                .or_default()
                .push_back((status, body.to_string()));
        }
        Self { responses }
    }

    fn next_for(&mut self, agent: &str) -> Option<(u16, String)> {
        self.responses.get_mut(agent)?.pop_front()
    }
}

#[derive(Clone)]
struct BrokerState {
    policies: Arc<RwLock<HashMap<String, AgentPolicy>>>,
    wires: Arc<RwLock<Vec<Wire>>>,
    usage: Arc<UsageStore>,
    client: reqwest::Client,
    upstream_scheme: &'static str,
    events: Arc<RwLock<Option<Arc<EventLog>>>>,
    replay: Arc<RwLock<Option<ReplayCache>>>,
    metrics: Arc<crate::network::metrics::BrokerMetrics>,
    auth_token: Option<Arc<String>>,
    /// Operator credential for changing the circuit breaker. Never given to
    /// agents; without it the breaker cannot be changed over HTTP.
    control_token: Option<Arc<String>>,
    metrics_auth: bool,
    tripped: Arc<std::sync::atomic::AtomicBool>,
    pending: Arc<std::sync::atomic::AtomicUsize>,
}

/// How long a request from an unknown address waits for a pending agent's
/// registration: the agent can call the broker before its start returns.
const REGISTRATION_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

impl BrokerState {
    fn is_control_authorized(&self, headers: &HeaderMap) -> bool {
        let Some(expected) = &self.control_token else {
            return false;
        };
        headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .is_some_and(|presented| constant_time_eq(presented.as_bytes(), expected.as_bytes()))
    }

    /// The policy for a source address. While an agent is being started, an
    /// unknown address may be that agent, so wait for its registration.
    async fn policy_for(&self, source_ip: &str) -> Option<AgentPolicy> {
        use std::sync::atomic::Ordering;
        let deadline = tokio::time::Instant::now() + REGISTRATION_GRACE;
        loop {
            if let Some(policy) = self.policies.read().await.get(source_ip) {
                return Some(policy.clone());
            }
            if self.pending.load(Ordering::SeqCst) == 0 || tokio::time::Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    }

    /// Check the bearer token when auth is enabled. Uses a constant-time
    /// comparison so the token can't be recovered by timing. Returns Ok(())
    /// when auth is disabled or the token matches.
    fn check_auth(
        &self,
        headers: &HeaderMap,
    ) -> Result<(), Box<axum::http::Response<axum::body::Body>>> {
        let Some(expected) = &self.auth_token else {
            return Ok(()); // auth disabled
        };
        let presented = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .unwrap_or("");
        if constant_time_eq(presented.as_bytes(), expected.as_bytes()) {
            Ok(())
        } else {
            Err(Box::new(deny(
                StatusCode::UNAUTHORIZED,
                "missing or invalid bearer token",
            )))
        }
    }

    /// True if the circuit breaker has tripped (deny-all).
    fn is_tripped(&self) -> bool {
        self.tripped.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Length-independent constant-time byte comparison for secret tokens.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

impl BrokerState {
    fn log(&self, kind: &str, agent: &str, detail: serde_json::Value) {
        if let Ok(guard) = self.events.try_read()
            && let Some(log) = guard.as_ref()
        {
            log.append(kind, agent, detail);
        }
    }
}

/// Generate a short correlation id for one broker request. Cheap, no deps:
/// a monotonic counter mixed with the low bits of a coarse timestamp so ids
/// stay unique across restarts within a run and are easy to grep.
fn next_req_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0);
    format!("req-{:x}{:04x}", t & 0xffff_ffff, n & 0xffff)
}

impl EgressBroker {
    pub fn new(usage: UsageStore) -> Self {
        Self::with_scheme(usage, "https")
    }

    /// Test-only: forward upstream over plain HTTP so tests can stand in a
    /// local mock upstream. Production always uses TLS.
    pub fn new_insecure_for_tests(usage: UsageStore) -> Self {
        Self::with_scheme(usage, "http")
    }

    fn with_scheme(usage: UsageStore, upstream_scheme: &'static str) -> Self {
        Self {
            policies: Arc::new(RwLock::new(HashMap::new())),
            wires: Arc::new(RwLock::new(Vec::new())),
            usage: Arc::new(usage),
            // Redirects are relayed, not followed: following one would send
            // the request, and the agent's API key, to an unvetted host.
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(std::time::Duration::from_secs(10))
                .read_timeout(std::time::Duration::from_secs(300))
                .build()
                .expect("reqwest client with static configuration"),
            upstream_scheme,
            events: Arc::new(RwLock::new(None)),
            replay: Arc::new(RwLock::new(None)),
            metrics: Arc::new(crate::network::metrics::BrokerMetrics::new()),
            auth_token: None,
            control_token: None,
            metrics_auth: false,
            tripped: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            pending: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    /// Require `Authorization: Bearer <token>` on egress/channels/tools.
    /// An empty token is treated as "no auth" so a misconfigured empty env
    /// var doesn't silently create an un-authenticatable broker.
    pub fn with_auth_token(mut self, token: Option<String>) -> Self {
        self.auth_token = token.filter(|t| !t.is_empty()).map(Arc::new);
        self
    }

    pub fn with_control_token(mut self, token: Option<String>) -> Self {
        self.control_token = token.filter(|t| !t.is_empty()).map(Arc::new);
        self
    }

    /// Opt in to requiring the bearer token on `/metrics` too (default off,
    /// so scraping works unchanged). No effect unless an auth token is set.
    pub fn with_metrics_auth(mut self, require: bool) -> Self {
        self.metrics_auth = require;
        self
    }

    /// Shared metrics handle (for tests / external inspection).
    pub fn metrics(&self) -> Arc<crate::network::metrics::BrokerMetrics> {
        self.metrics.clone()
    }

    /// Handle to the circuit-breaker flag. Trip it (store `true`) to make the
    /// broker deny all protected requests with 503 — a kill switch. Cloneable
    /// so a monitor task or signal handler can trip it out-of-band.
    pub fn breaker(&self) -> Arc<std::sync::atomic::AtomicBool> {
        self.tripped.clone()
    }

    /// Attach a flight recorder. All subsequent broker activity is logged.
    pub async fn attach_event_log(&self, log: Arc<EventLog>) {
        *self.events.write().await = Some(log);
    }

    /// Enter replay mode: egress requests are answered from the cache
    /// instead of the live upstream. Unknown requests get 410 GONE.
    pub async fn enable_replay(&self, cache: ReplayCache) {
        *self.replay.write().await = Some(cache);
    }

    /// Declare an allowed agent-to-agent wire.
    pub async fn add_wire(&self, wire: Wire) {
        self.wires.write().await.push(wire);
    }

    /// Register (or replace) an agent's egress policy. Keyed by source IP.
    pub async fn register(&self, policy: AgentPolicy) {
        let mut policies = self.policies.write().await;
        for ip in &policy.source_ips {
            policies.insert(ip.clone(), policy.clone());
        }
    }

    /// Call before starting an agent whose policy is registered once its
    /// address is known; requests from unknown addresses then wait for it.
    /// Pair with `registration_done`, whether or not the start succeeds.
    pub fn expect_registration(&self) {
        self.pending
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn registration_done(&self) {
        use std::sync::atomic::Ordering::SeqCst;
        let mut current = self.pending.load(SeqCst);
        while current > 0 {
            match self
                .pending
                .compare_exchange(current, current - 1, SeqCst, SeqCst)
            {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
    }

    pub async fn unregister(&self, agent_name: &str) {
        let mut policies = self.policies.write().await;
        policies.retain(|_, p| p.agent_name != agent_name);
    }

    /// Serve on the given address until the process exits. Returns the bound
    /// local address (useful when binding port 0 in tests).
    pub async fn bind(&self, addr: SocketAddr) -> Result<(SocketAddr, BoundBroker)> {
        let router = self.make_service();
        let listener = tokio::net::TcpListener::bind(addr).await?;
        let local = listener.local_addr()?;
        tracing::info!(%local, "Egress broker listening");

        Ok((local, BoundBroker { listener, router }))
    }

    /// Serve one agent on a Unix socket. Every request on it is attributed
    /// to `attributed_as`, the address that agent's policy is registered
    /// under, so the policy, budget and recorder paths are the same as for
    /// TCP. Used where agents have no IP of their own (macOS microVMs).
    pub async fn bind_unix(
        &self,
        path: &std::path::Path,
        attributed_as: SocketAddr,
    ) -> Result<BoundUnixBroker> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let _ = std::fs::remove_file(path);
        let inner = tokio::net::UnixListener::bind(path)?;
        tracing::info!(path = %path.display(), %attributed_as, "Egress broker listening on unix socket");
        Ok(BoundUnixBroker {
            listener: AttributedUnixListener {
                inner,
                addr: attributed_as,
            },
            router: self.make_service(),
        })
    }

    fn make_service(
        &self,
    ) -> axum::extract::connect_info::IntoMakeServiceWithConnectInfo<axum::Router, SocketAddr> {
        let state = BrokerState {
            policies: self.policies.clone(),
            wires: self.wires.clone(),
            usage: self.usage.clone(),
            client: self.client.clone(),
            upstream_scheme: self.upstream_scheme,
            events: self.events.clone(),
            replay: self.replay.clone(),
            metrics: self.metrics.clone(),
            auth_token: self.auth_token.clone(),
            control_token: self.control_token.clone(),
            metrics_auth: self.metrics_auth,
            tripped: self.tripped.clone(),
            pending: self.pending.clone(),
        };

        axum::Router::new()
            .route("/healthz", axum::routing::get(|| async { "ok" }))
            .route("/metrics", axum::routing::get(handle_metrics))
            // Runtime circuit-breaker control (auth-gated): GET reads state,
            // POST {"tripped":bool} trips (incident kill switch) or resets it
            // WITHOUT restarting the broker (which would drop every agent).
            .route(
                "/control/breaker",
                axum::routing::get(handle_breaker_get).post(handle_breaker_post),
            )
            .route("/egress/{host}/{*path}", axum::routing::any(handle_egress))
            .route("/egress/{host}", axum::routing::any(handle_egress_root))
            .route("/egress/{host}/", axum::routing::any(handle_egress_root))
            .route("/channels/{channel}", axum::routing::post(handle_channel))
            .route("/tools/{tool}", axum::routing::post(handle_tool))
            // Raise the inbound body limit well past axum's 2 MB default:
            // LLM requests with images (vision) or large context routinely
            // exceed 2 MB and would otherwise be rejected with 413 before
            // ever reaching allowlist/budget/forwarding. The ceiling is
            // still bounded (configurable via QONTAIN_MAX_REQUEST_BYTES) so
            // a single request can't exhaust memory.
            .layer(axum::extract::DefaultBodyLimit::max(max_request_bytes()))
            .with_state(state)
            .into_make_service_with_connect_info::<SocketAddr>()
    }
}

/// A broker bound to one agent's Unix socket; see `EgressBroker::bind_unix`.
pub struct BoundUnixBroker {
    listener: AttributedUnixListener,
    router: axum::extract::connect_info::IntoMakeServiceWithConnectInfo<axum::Router, SocketAddr>,
}

impl BoundUnixBroker {
    pub async fn serve(self) -> Result<()> {
        use axum::serve::ListenerExt;
        axum::serve(self.listener.tap_io(|_| {}), self.router).await?;
        Ok(())
    }
}

/// Unix listener that reports a fixed peer address for every connection.
struct AttributedUnixListener {
    inner: tokio::net::UnixListener,
    addr: SocketAddr,
}

impl axum::serve::Listener for AttributedUnixListener {
    type Io = tokio::net::UnixStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok((stream, _)) => return (stream, self.addr),
                Err(e) => {
                    tracing::warn!(error = %e, "unix socket accept failed");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.addr)
    }
}

/// A broker bound to a socket, ready to serve. Split from `bind` so callers
/// can learn the port before the serve future is polled.
pub struct BoundBroker {
    listener: tokio::net::TcpListener,
    router: axum::extract::connect_info::IntoMakeServiceWithConnectInfo<axum::Router, SocketAddr>,
}

impl BoundBroker {
    pub async fn serve(self) -> Result<()> {
        axum::serve(self.listener, self.router).await?;
        Ok(())
    }
}

/// GET /metrics — Prometheus text exposition. Scrapeable by any Prometheus /
/// OTel-collector sidecar, on EC2, ECS, or k8s. Open by default; requires
/// the bearer token only when `metrics_auth` is opted in (the totals reveal
/// fleet spend/usage, which shouldn't leak on a shared host).
async fn handle_metrics(
    State(state): State<BrokerState>,
    headers: HeaderMap,
) -> axum::http::Response<axum::body::Body> {
    if state.metrics_auth
        && let Err(resp) = state.check_auth(&headers)
    {
        return *resp;
    }
    axum::http::Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/plain; version=0.0.4")
        .body(axum::body::Body::from(state.metrics.render_prometheus()))
        .unwrap_or_else(|_| deny(StatusCode::INTERNAL_SERVER_ERROR, "metrics render failed"))
}

/// GET /control/breaker — report the circuit-breaker state. Auth-gated (it
/// reveals whether egress is currently halted).
async fn handle_breaker_get(
    State(state): State<BrokerState>,
    headers: HeaderMap,
) -> axum::http::Response<axum::body::Body> {
    if let Err(resp) = state.check_auth(&headers) {
        return *resp;
    }
    breaker_state_response(&state)
}

/// POST /control/breaker {"tripped": bool} — trip (manual incident kill
/// switch) or reset the circuit breaker at runtime, without restarting the
/// broker. Auth-gated. Before this, a tripped breaker (e.g. from the
/// aggregate spend ceiling) could ONLY be cleared by a full restart, which
/// drops every agent.
async fn handle_breaker_post(
    State(state): State<BrokerState>,
    headers: HeaderMap,
    body: Bytes,
) -> axum::http::Response<axum::body::Body> {
    if !state.is_control_authorized(&headers) {
        return deny(
            StatusCode::FORBIDDEN,
            "changing the breaker needs the control token (QONTAIN_CONTROL_TOKEN)",
        );
    }
    let tripped = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(v) => v.get("tripped").and_then(|t| t.as_bool()),
        Err(_) => None,
    };
    let Some(tripped) = tripped else {
        return deny(
            StatusCode::UNPROCESSABLE_ENTITY,
            "body must be JSON with a boolean \"tripped\" field",
        );
    };
    state
        .tripped
        .store(tripped, std::sync::atomic::Ordering::Relaxed);
    tracing::warn!(tripped, "Circuit breaker set via control endpoint");
    breaker_state_response(&state)
}

fn breaker_state_response(state: &BrokerState) -> axum::http::Response<axum::body::Body> {
    let body = serde_json::json!({ "tripped": state.is_tripped() }).to_string();
    axum::http::Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body))
        .unwrap_or_else(|_| deny(StatusCode::INTERNAL_SERVER_ERROR, "response build failed"))
}

/// `/egress/{host}` and `/egress/{host}/`: the host's root path, which the
/// wildcard route cannot match because `{*path}` needs at least one segment.
async fn handle_egress_root(
    state: State<BrokerState>,
    peer: ConnectInfo<SocketAddr>,
    Path(host): Path<String>,
    uri: axum::extract::OriginalUri,
    method: axum::http::Method,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    handle_egress(
        state,
        peer,
        Path((host, String::new())),
        uri,
        method,
        headers,
        body,
    )
    .await
}

async fn handle_egress(
    State(state): State<BrokerState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path((raw_host, path)): Path<(String, String)>,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    method: axum::http::Method,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let source_ip = peer.ip().to_string();
    // Correlation id for this request, threaded through every log line and
    // flight-recorder event so one egress call can be traced end to end.
    let req_id = next_req_id();

    // --- 0. Circuit breaker + auth gate (before any work) ---
    if state.is_tripped() {
        state.metrics.inc_egress_denied();
        return deny(
            StatusCode::SERVICE_UNAVAILABLE,
            "broker circuit breaker tripped: egress halted",
        );
    }
    if let Err(resp) = state.check_auth(&headers) {
        state.metrics.inc_egress_denied();
        return *resp;
    }
    let Some(host) = egress_host(&raw_host) else {
        tracing::warn!(%req_id, %source_ip, host = %raw_host, "Egress denied: invalid host");
        state.metrics.inc_egress_denied();
        return deny(StatusCode::FORBIDDEN, "invalid egress host");
    };

    // --- 1. Attribution: which agent is this? ---
    let policy = state.policy_for(&source_ip).await;
    let Some(policy) = policy else {
        tracing::warn!(%req_id, %source_ip, %host, "Egress denied: unknown source");
        state.metrics.inc_egress_denied();
        state.log(
            events::kind::EGRESS_DENIED,
            "unknown",
            serde_json::json!({"req_id": req_id, "host": host, "reason": "unknown_source", "source_ip": source_ip}),
        );
        return deny(
            StatusCode::FORBIDDEN,
            "unknown source: no agent registered for this address",
        );
    };
    let agent = policy.agent_name.clone();

    // --- 2. Allowlist: checked per-request against the hostname, so DNS
    // rotation can never silently break or bypass the policy. ---
    if !policy.allows(&host) {
        tracing::warn!(%req_id, agent = %agent, %host, "Egress denied: host not in allowlist");
        state.metrics.inc_egress_denied();
        state.log(
            events::kind::EGRESS_DENIED,
            &agent,
            serde_json::json!({"req_id": req_id, "host": host, "reason": "not_in_allowlist"}),
        );
        return deny(
            StatusCode::FORBIDDEN,
            "destination host not in this agent's outbound allowlist",
        );
    }

    // --- 3. Budget admission control: reserve an estimate BEFORE sending,
    // counting recorded usage AND in-flight reservations. This bounds the
    // concurrent-burst overshoot: without it, N parallel requests all read
    // the same pre-burst usage and every one is admitted (measured 50x a
    // 1000-token budget). The reservation is released and reconciled with
    // actual usage after the response. `est_*` stay in scope for release.
    let (est_tokens, est_cost) = estimate_request_cost(&body);
    // The reservation held for this request (if any budget applies), freed
    // on every exit path below. An individual id (not a running sum) so a
    // lost release just expires via TTL instead of corrupting a counter.
    let mut reservation: Option<crate::state::usage::ReservationId> = None;
    if let Some(budget) = &policy.budget {
        match state.usage.try_reserve_egress(
            &agent,
            budget.max_tokens,
            budget.max_cost_usd,
            est_tokens,
            est_cost,
        ) {
            Ok(Some(id)) => reservation = Some(id),
            // Over budget: honor the policy's on_exceed action. `warn` is a
            // SOFT limit — log and let the request through (still reserving
            // so accounting balances); `stop`/`pause` are HARD — deny with
            // 429. Previously every action denied, silently breaking `warn`.
            Ok(None) => {
                let usage = state.usage.get(&agent).unwrap_or_default();
                match budget.on_exceed {
                    crate::spec::BudgetAction::Warn => {
                        tracing::warn!(
                            agent = %agent,
                            tokens = usage.total_tokens(),
                            cost = usage.cost_usd,
                            "Budget exceeded (on_exceed=warn) — allowing request"
                        );
                        state.log(
                            events::kind::EGRESS_DENIED,
                            &agent,
                            serde_json::json!({
                                "host": host,
                                "reason": "budget_exceeded_warn",
                                "action": "allowed",
                                "tokens": usage.total_tokens(),
                                "cost_usd": usage.cost_usd,
                            }),
                        );
                        // Count this request's estimate even though we let it
                        // through, so release_egress below stays balanced.
                        reservation = Some(
                            state
                                .usage
                                .force_reserve_egress(&agent, est_tokens, est_cost),
                        );
                    }
                    crate::spec::BudgetAction::Stop | crate::spec::BudgetAction::Pause => {
                        tracing::warn!(
                            %req_id,
                            agent = %agent,
                            tokens = usage.total_tokens(),
                            cost = usage.cost_usd,
                            action = ?budget.on_exceed,
                            "Egress denied: budget exhausted"
                        );
                        state.metrics.inc_egress_denied();
                        state.log(
                            events::kind::EGRESS_DENIED,
                            &agent,
                            serde_json::json!({
                                "req_id": req_id,
                                "host": host,
                                "reason": "budget_exhausted",
                                "tokens": usage.total_tokens(),
                                "cost_usd": usage.cost_usd,
                            }),
                        );
                        return deny(
                            StatusCode::TOO_MANY_REQUESTS,
                            "budget exhausted: request denied by admission control",
                        );
                    }
                }
            }
            Err(e) => {
                tracing::error!(agent = %agent, error = %e, "Usage store reserve failed");
                return deny(StatusCode::INTERNAL_SERVER_ERROR, "usage store unavailable");
            }
        }
    }

    // --- Replay mode: serve the recorded response, never touch upstream ---
    {
        let mut replay = state.replay.write().await;
        if let Some(cache) = replay.as_mut() {
            // Replay spends no real budget: release the reservation.
            if let Some(id) = reservation {
                state.usage.release_egress(&agent, id);
            }
            return match cache.next_for(&agent) {
                Some((status, recorded_body)) => {
                    tracing::info!(agent = %agent, %host, status, "Replay: serving recorded response");
                    axum::http::Response::builder()
                        .status(StatusCode::from_u16(status).unwrap_or(StatusCode::OK))
                        .header("content-type", "application/json")
                        .header("x-qontain-replay", "1")
                        .body(axum::body::Body::from(recorded_body))
                        .unwrap_or_else(|_| {
                            deny(StatusCode::INTERNAL_SERVER_ERROR, "replay failed")
                        })
                }
                None => deny(
                    StatusCode::GONE,
                    "replay cache exhausted: no more recorded responses for this agent",
                ),
            };
        }
    }

    // --- 4. Forward over TLS from the host side ---
    let Ok(mut url) = reqwest::Url::parse(&format!("{}://{host}/", state.upstream_scheme)) else {
        return deny(StatusCode::FORBIDDEN, "invalid egress host");
    };
    url.set_path(&path);
    url.set_query(uri.query());
    let mut request = state
        .client
        .request(method, url.clone())
        .body(body.to_vec());

    // When broker auth is enabled, the inbound `Authorization` header was OUR
    // bearer token (agent -> broker leg) — it must NOT be forwarded upstream,
    // or (a) the qontain shared secret leaks to every upstream and (b) it
    // clobbers the agent's real API-key auth. It's hop-by-hop for this leg.
    // When auth is OFF, `Authorization` is the agent's own API key (e.g.
    // OpenAI) and must pass through, so only strip it when auth is on.
    let strip_authorization = state.auth_token.is_some();
    for (name, value) in headers.iter() {
        // Host is set by reqwest from the URL; hop-by-hop headers dropped.
        let n = name.as_str().to_ascii_lowercase();
        if n == "host" || n == "content-length" || n == "connection" {
            continue;
        }
        if strip_authorization && n == "authorization" {
            continue;
        }
        request = request.header(name, value);
    }

    let bytes_out = body.len() as u64;

    let response = match request.send().await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(%req_id, agent = %agent, %url, error = %e, "Upstream request failed");
            state.metrics.inc_upstream_error();
            if let Some(id) = reservation {
                state.usage.release_egress(&agent, id);
            }
            return deny(StatusCode::BAD_GATEWAY, "upstream request failed");
        }
    };

    // Admitted and forwarded.
    state.metrics.inc_egress();

    let status = response.status();
    let response_headers = response.headers().clone();

    // --- 5 & 6. Stream the response to the agent while metering from a tap.
    // Buffering the whole body (response.bytes().await) broke SSE token
    // streaming — the agent got nothing until the full response completed
    // (measured ~900ms for a 3-chunk stream). Now chunks are relayed as
    // they arrive; we keep a bounded HEAD buffer (for the flight recorder /
    // replay) and a rolling TAIL buffer (for usage extraction — SSE emits
    // its usage event last), then meter when the stream ends.
    use futures_util::StreamExt;

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(16);
    let meter_state = state.clone();
    let meter_agent = agent.clone();
    let meter_host = host.clone();
    let meter_path = path.clone();
    let meter_req_id = req_id.clone();
    let meter_reservation = reservation;

    tokio::spawn(async move {
        let mut upstream = response.bytes_stream();
        let mut head: Vec<u8> = Vec::new();
        let mut tail: std::collections::VecDeque<u8> = std::collections::VecDeque::new();
        let mut total_in: u64 = 0;
        let mut client_gone = false;

        while let Some(chunk) = upstream.next().await {
            match chunk {
                Ok(bytes) => {
                    total_in += bytes.len() as u64;
                    // HEAD: first MAX_RECORDED_BODY bytes for replay.
                    if head.len() < MAX_RECORDED_BODY {
                        let take = (MAX_RECORDED_BODY - head.len()).min(bytes.len());
                        head.extend_from_slice(&bytes[..take]);
                    }
                    // TAIL: last METER_TAIL bytes for usage extraction.
                    tail.extend(bytes.iter().copied());
                    while tail.len() > METER_TAIL {
                        tail.pop_front();
                    }
                    // Forward to the agent. If the agent disconnected, keep
                    // draining upstream so metering reflects real spend.
                    if !client_gone && tx.send(Ok(bytes)).await.is_err() {
                        client_gone = true;
                    }
                }
                Err(e) => {
                    tracing::error!(agent = %meter_agent, error = %e, "Upstream stream error");
                    let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
                    break;
                }
            }
        }
        drop(tx); // close the client stream

        // Meter: try the head as a whole JSON body first, else the tail as SSE.
        let metered = metering::extract_usage(&head).or_else(|| {
            let tail_bytes: Vec<u8> = tail.iter().copied().collect();
            std::str::from_utf8(&tail_bytes)
                .ok()
                .and_then(metering::extract_usage_from_sse)
        });
        let (prompt, completion, cost) = metered
            .map(|m| (m.prompt_tokens, m.completion_tokens, m.cost_usd))
            .unwrap_or((0, 0, 0.0));

        if let Err(e) =
            meter_state
                .usage
                .record(&meter_agent, prompt, completion, cost, total_in, bytes_out)
        {
            tracing::error!(req_id = %meter_req_id, agent = %meter_agent, error = %e, "Failed to record usage");
        }
        meter_state.metrics.add_usage(prompt, completion, cost);
        if let Some(id) = meter_reservation {
            meter_state.usage.release_egress(&meter_agent, id);
        }

        tracing::info!(
            req_id = %meter_req_id,
            agent = %meter_agent, host = %meter_host, status = %status,
            prompt_tokens = prompt, completion_tokens = completion, cost_usd = cost,
            "Egress request completed"
        );

        meter_state.log(
            events::kind::EGRESS,
            &meter_agent,
            serde_json::json!({
                "req_id": meter_req_id,
                "host": meter_host,
                "path": meter_path,
                "status": status.as_u16(),
                "prompt_tokens": prompt,
                "completion_tokens": completion,
                "cost_usd": cost,
                "bytes_out": bytes_out,
                "bytes_in": total_in,
                "response_body": recorded_body_for_log(&head),
                "response_truncated": total_in as usize > head.len(),
            }),
        );
    });

    let body_stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });

    let mut builder = axum::http::Response::builder().status(status);
    for (name, value) in response_headers.iter() {
        let n = name.as_str().to_ascii_lowercase();
        if n == "transfer-encoding" || n == "connection" || n == "content-length" {
            continue;
        }
        builder = builder.header(name, value);
    }
    builder
        .body(axum::body::Body::from_stream(body_stream))
        .unwrap_or_else(|_| {
            axum::http::Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(axum::body::Body::from("response relay failed"))
                .unwrap()
        })
}

/// Agent-to-agent messaging along declared wires only.
/// POST /channels/{channel} — the broker resolves the wire whose source is
/// the calling agent and whose channel name matches, forwards the payload
/// to the destination agent, and records the exchange.
async fn handle_channel(
    State(state): State<BrokerState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(channel): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let source_ip = peer.ip().to_string();

    if state.is_tripped() {
        return deny(
            StatusCode::SERVICE_UNAVAILABLE,
            "broker circuit breaker tripped: channels halted",
        );
    }
    if let Err(resp) = state.check_auth(&headers) {
        return *resp;
    }

    let policy = state.policy_for(&source_ip).await;
    let Some(policy) = policy else {
        return deny(
            StatusCode::FORBIDDEN,
            "unknown source: no agent registered for this address",
        );
    };
    let agent = policy.agent_name.clone();

    // Only declared wires route. No wire, no path — this is the whole point.
    let wire = {
        let wires = state.wires.read().await;
        wires
            .iter()
            .find(|w| w.from_agent == agent && w.channel == channel)
            .cloned()
    };
    let Some(wire) = wire else {
        tracing::warn!(agent = %agent, %channel, "Channel denied: no declared wire");
        state.metrics.inc_channel_denied();
        return deny(
            StatusCode::FORBIDDEN,
            "no declared wire for this agent and channel",
        );
    };

    // Contract enforcement: when the wire declares a schema, the payload
    // must be JSON and must conform — rejected before delivery otherwise.
    if let Some(schema) = &wire.schema {
        let parsed: serde_json::Value = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                state.metrics.inc_channel_denied();
                state.log(
                    events::kind::CHANNEL_MESSAGE,
                    &agent,
                    serde_json::json!({
                        "channel": channel, "to_agent": wire.to_agent,
                        "outcome": "rejected_not_json", "error": e.to_string(),
                    }),
                );
                return deny(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "wire declares a schema but payload is not valid JSON",
                );
            }
        };
        let violations = crate::spec::schema::validate(schema, &parsed);
        if !violations.is_empty() {
            tracing::warn!(agent = %agent, %channel, ?violations, "Channel payload rejected by schema");
            state.metrics.inc_channel_denied();
            state.log(
                events::kind::CHANNEL_MESSAGE,
                &agent,
                serde_json::json!({
                    "channel": channel, "to_agent": wire.to_agent,
                    "outcome": "rejected_schema", "violations": violations,
                }),
            );
            return deny_with_detail(
                StatusCode::UNPROCESSABLE_ENTITY,
                "payload does not conform to the wire's schema",
                serde_json::json!({"violations": violations}),
            );
        }
    }

    let url = format!("http://{}/channels/{}", wire.to_addr, channel);
    let response = match state
        .client
        .post(&url)
        .header("x-qontain-source-agent", &agent)
        .header("x-qontain-channel", &channel)
        .body(body.to_vec())
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(agent = %agent, %url, error = %e, "Channel delivery failed");
            return deny(StatusCode::BAD_GATEWAY, "channel delivery failed");
        }
    };

    let status = response.status();
    let response_body = response.bytes().await.unwrap_or_default();

    state.metrics.inc_channel();
    state.log(
        events::kind::CHANNEL_MESSAGE,
        &agent,
        serde_json::json!({
            "channel": channel,
            "to_agent": wire.to_agent,
            "bytes": body.len(),
            "status": status.as_u16(),
        }),
    );

    axum::http::Response::builder()
        .status(status)
        .body(axum::body::Body::from(response_body))
        .unwrap_or_else(|_| deny(StatusCode::INTERNAL_SERVER_ERROR, "channel relay failed"))
}

/// Tool invocation via the broker: enforces the agent's tools_allowed list
/// and max_tool_calls budget, then dispatches to the tool endpoint from the
/// QONTAIN_TOOL_{NAME} env var (host-side tool services). Records every call.
async fn handle_tool(
    State(state): State<BrokerState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(tool): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let source_ip = peer.ip().to_string();

    if state.is_tripped() {
        return deny(
            StatusCode::SERVICE_UNAVAILABLE,
            "broker circuit breaker tripped: tools halted",
        );
    }
    if let Err(resp) = state.check_auth(&headers) {
        state.metrics.inc_tool_denied();
        return *resp;
    }

    let policy = state.policy_for(&source_ip).await;
    let Some(policy) = policy else {
        return deny(
            StatusCode::FORBIDDEN,
            "unknown source: no agent registered for this address",
        );
    };
    let agent = policy.agent_name.clone();

    // --- tools_allowed enforcement ---
    if !policy.tools_allowed.iter().any(|t| t == &tool) {
        tracing::warn!(agent = %agent, %tool, "Tool denied: not in tools_allowed");
        state.metrics.inc_tool_denied();
        state.log(
            events::kind::TOOL_CALL,
            &agent,
            serde_json::json!({"tool": tool, "outcome": "denied_not_allowed"}),
        );
        return deny(
            StatusCode::FORBIDDEN,
            "tool not in this agent's tools_allowed list",
        );
    }

    // --- max_tool_calls admission control ---
    // Atomic check-and-reserve under the store lock: checking the count and
    // recording the call must be one operation, or concurrent requests all
    // pass the check before any records (observed: 20 parallel calls
    // admitting 12 against a budget of 3). A budget with no max_tool_calls
    // still reserves (records) the call but is never rejected.
    let max_calls = policy.budget.as_ref().and_then(|b| b.max_tool_calls);
    match state.usage.try_reserve_tool_call(&agent, max_calls) {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!(agent = %agent, "Tool denied: max_tool_calls reached");
            state.metrics.inc_tool_denied();
            state.log(
                events::kind::TOOL_CALL,
                &agent,
                serde_json::json!({"tool": tool, "outcome": "denied_budget"}),
            );
            return deny(
                StatusCode::TOO_MANY_REQUESTS,
                "max_tool_calls exhausted: request denied by admission control",
            );
        }
        Err(e) => {
            tracing::error!(agent = %agent, error = %e, "Usage store reserve failed");
            return deny(StatusCode::INTERNAL_SERVER_ERROR, "usage store unavailable");
        }
    }

    // --- dispatch: tool services are host-side HTTP endpoints registered
    // via env (QONTAIN_TOOL_WEB_SEARCH=http://127.0.0.1:9201 etc.) ---
    let env_key = format!(
        "QONTAIN_TOOL_{}",
        tool.to_ascii_uppercase().replace('-', "_")
    );
    let Ok(endpoint) = std::env::var(&env_key) else {
        state.log(
            events::kind::TOOL_CALL,
            &agent,
            serde_json::json!({"tool": tool, "outcome": "no_backend"}),
        );
        return deny(
            StatusCode::NOT_IMPLEMENTED,
            "no backend registered for this tool on the host",
        );
    };

    let response = match state
        .client
        .post(&endpoint)
        .body(body.to_vec())
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(agent = %agent, %tool, error = %e, "Tool backend failed");
            return deny(StatusCode::BAD_GATEWAY, "tool backend request failed");
        }
    };

    let status = response.status();
    let response_body = response.bytes().await.unwrap_or_default();

    state.metrics.inc_tool_call();
    state.log(
        events::kind::TOOL_CALL,
        &agent,
        serde_json::json!({"tool": tool, "outcome": "ok", "status": status.as_u16()}),
    );

    axum::http::Response::builder()
        .status(status)
        .body(axum::body::Body::from(response_body))
        .unwrap_or_else(|_| deny(StatusCode::INTERNAL_SERVER_ERROR, "tool relay failed"))
}

fn deny(status: StatusCode, message: &str) -> axum::http::Response<axum::body::Body> {
    axum::http::Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(format!(
            "{{\"error\":{{\"type\":\"qontain_egress_denied\",\"message\":\"{}\"}}}}",
            message
        )))
        .unwrap()
}

fn deny_with_detail(
    status: StatusCode,
    message: &str,
    detail: serde_json::Value,
) -> axum::http::Response<axum::body::Body> {
    let body = serde_json::json!({
        "error": {"type": "qontain_egress_denied", "message": message, "detail": detail}
    });
    axum::http::Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap()
}
