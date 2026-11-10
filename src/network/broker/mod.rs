//! The egress broker: the semantic gateway every agent's outbound LLM/API
//! call, tool call and agent-to-agent message goes through, which is what
//! makes attribution, allowlisting, token metering and budget admission
//! possible at all.
//!
//! Agents address it as `http://<broker>/egress/{host}/{path...}`; the broker
//! forwards to `https://{host}/{path...}` and relays the response. LLM SDKs
//! need no code changes: qontain injects e.g.
//! `ANTHROPIC_BASE_URL=http://<broker>/egress/api.anthropic.com`. It is
//! also an HTTP(S) forward proxy for other tools (see `proxy`).

mod admission;
mod attribution;
mod auth;
mod channels;
mod control;
mod credentials;
pub mod destination;
mod egress;
mod headers;
mod host;
mod inflight;
mod meter_tap;
#[cfg(test)]
mod property_tests;
mod proxy;
mod rate;
mod replay;
pub mod sigv4;
mod tools;
pub mod wire_auth;

pub use attribution::RegistrationGuard;
pub use auth::TOKEN_HEADER;
pub use credentials::{Credential, RELOAD_INTERVAL as CREDENTIAL_RELOAD_INTERVAL};
pub use host::{AllowEntry, Allowlist, HostPattern, HostScope, Verdict, egress_host, host_allowed};
pub use replay::{ReplayCache, ReplayMode};
pub use wire_auth::WireKey;

use crate::network::metrics::BrokerMetrics;
use crate::spec::{Budget, RecordMode};
use crate::state::budget_store::BudgetStore;
use crate::state::events::{EventKind, EventLog, Outcome};
use crate::state::usage::UsageStore;
use anyhow::Result;
use axum::body::Body;
use axum::http::{Response, StatusCode};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};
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
    /// Signs each delivery; only the destination agent holds it.
    pub key: WireKey,
}

/// Per-agent egress policy registered with the broker at agent start.
#[derive(Debug, Clone, Default)]
pub struct AgentPolicy {
    pub agent_name: String,
    /// Source IPs attributed to this agent (container IP, plus loopback in
    /// single-agent dev mode).
    pub source_ips: Vec<String>,
    /// Hosts the agent may reach: `host` with its subdomains ("anthropic.com"
    /// matches "api.anthropic.com" but never "evil-anthropic.com"), `=host`
    /// alone, or `*.host` for subdomains only; see [`Allowlist`].
    pub allowed_hosts: Vec<String>,
    /// Structured outbound entries, restricted to methods and paths.
    pub outbound_rules: Vec<crate::spec::outbound::OutboundRule>,
    pub budget: Option<Budget>,
    /// Tools this agent may invoke via the broker's /tools endpoint.
    pub tools_allowed: Vec<String>,
    /// Credentials the broker injects, at most one per host. On those hosts
    /// every credential the agent sends is dropped; on other allowlisted
    /// hosts the agent's own headers pass through.
    pub credentials: Vec<Credential>,
    /// `host/path-prefix` endpoints of known providers this agent may call
    /// under a token or cost budget although the broker cannot meter them.
    pub unmetered: Vec<String>,
    /// What the flight recorder keeps of this agent's requests.
    pub record: RecordMode,
}

impl AgentPolicy {
    /// This policy's compiled allowlist.
    pub fn allowlist(&self) -> Allowlist {
        Allowlist::new(&self.allowed_hosts, &self.outbound_rules)
    }
}

/// Whether `policy` lets its agent open a tunnel to `host` (a host name,
/// no port) on `port`; see [`Allowlist::allows_connect`].
pub fn connect_allowed(policy: &AgentPolicy, host: &str, port: u16) -> bool {
    policy.allowlist().allows_connect(host, port)
}

/// The agent label for requests no registered agent can be found for. Agent
/// names cannot contain `<`, so it never names a real agent.
pub const UNKNOWN_AGENT: &str = "<unknown>";

/// Bodies archived per egress event in the flight recorder. Larger responses
/// are still relayed whole, but are recorded truncated and cannot be
/// replayed.
const MAX_RECORDED_BODY: usize = 256 * 1024;

/// Default ceiling for request bodies, and for tool and channel responses
/// the broker has to buffer.
const DEFAULT_MAX_BODY_BYTES: usize = 32 * 1024 * 1024;

/// The body ceiling configured by `QONTAIN_MAX_REQUEST_BYTES`.
pub fn max_body_bytes_from(value: Option<&str>) -> usize {
    value
        .and_then(|v| v.trim().parse().ok())
        .filter(|n| *n > 0)
        .unwrap_or(DEFAULT_MAX_BODY_BYTES)
}

/// Everything the request handlers share.
struct BrokerState {
    attribution: attribution::Attribution,
    wires: RwLock<HashMap<(String, String), Wire>>,
    usage: UsageStore,
    /// Where admission reserves budget; `usage` unless budgets are shared.
    budgets: Option<Arc<dyn BudgetStore>>,
    client: reqwest::Client,
    upstream_scheme: &'static str,
    /// Where egress and tunnels may connect (see `destination`).
    destinations: Arc<destination::Destinations>,
    events: OnceLock<Arc<EventLog>>,
    replay: OnceLock<ReplayCache>,
    metrics: Arc<BrokerMetrics>,
    auth_token: Option<String>,
    control_token: Option<String>,
    metrics_auth: bool,
    tripped: Arc<AtomicBool>,
    tool_endpoints: HashMap<String, String>,
    max_body_bytes: usize,
    in_flight: Arc<inflight::InFlight>,
    tunnels: Arc<inflight::InFlight>,
    tunnel_idle: std::time::Duration,
    tunnel_max: std::time::Duration,
    /// Refuse what cannot be recorded (`QONTAIN_RECORDER_REQUIRED=1`).
    recorder_required: bool,
    rates: rate::RateLimits,
    prices: Arc<crate::network::provider::prices::Prices>,
    /// Test-only host -> address overrides; see `with_test_resolution`.
    resolve_overrides: Vec<(String, SocketAddr)>,
}

/// The client the broker sends upstream with. Redirects are relayed, not
/// followed: following one would send the request, and its credential, to
/// an unvetted host.
///
/// Upstream certificates are verified against the bundled web roots, the
/// operating system's roots, and `extra_roots` (`QONTAIN_EXTRA_CA_FILE`).
fn upstream_client(
    resolve: &[(String, SocketAddr)],
    extra_roots: &[reqwest::Certificate],
    destinations: Option<&Arc<destination::Destinations>>,
) -> reqwest::Client {
    let builder = |native: bool| {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(10))
            .read_timeout(std::time::Duration::from_secs(300))
            .tls_built_in_native_certs(native);
        for (host, addr) in resolve {
            builder = builder.resolve(host, *addr);
        }
        for cert in extra_roots {
            builder = builder.add_root_certificate(cert.clone());
        }
        if let Some(destinations) = destinations {
            builder =
                builder.dns_resolver(Arc::new(destination::GuardedResolver(destinations.clone())));
        }
        builder
    };
    builder(true).build().unwrap_or_else(|e| {
        tracing::warn!(error = %e, "Cannot use the system's root certificates; using the bundled ones");
        builder(false)
            .build()
            .expect("reqwest client with static configuration")
    })
}

/// The variable naming a PEM bundle of extra CAs the broker trusts upstream.
pub const EXTRA_CA_ENV: &str = "QONTAIN_EXTRA_CA_FILE";

/// The certificates of a PEM bundle; an error if there are none.
pub fn load_ca_bundle(path: &std::path::Path) -> Result<Vec<reqwest::Certificate>> {
    let pem = std::fs::read(path)
        .map_err(|e| anyhow::anyhow!("{EXTRA_CA_ENV} {}: {e}", path.display()))?;
    let certs = reqwest::Certificate::from_pem_bundle(&pem)
        .map_err(|e| anyhow::anyhow!("{EXTRA_CA_ENV} {}: {e}", path.display()))?;
    if certs.is_empty() {
        anyhow::bail!(
            "{EXTRA_CA_ENV} {}: no PEM certificates in it",
            path.display()
        );
    }
    Ok(certs)
}

/// The extra CAs `QONTAIN_EXTRA_CA_FILE` names (none when unset), read once.
/// Call it before starting a broker so a bad file fails the start; a broker
/// that is built anyway logs the error and trusts no extra CA.
pub fn extra_roots() -> Result<&'static [reqwest::Certificate]> {
    static ROOTS: OnceLock<std::result::Result<Vec<reqwest::Certificate>, String>> =
        OnceLock::new();
    let loaded = ROOTS.get_or_init(|| match std::env::var_os(EXTRA_CA_ENV) {
        Some(path) if !path.is_empty() => {
            load_ca_bundle(std::path::Path::new(&path)).map_err(|e| e.to_string())
        }
        _ => Ok(Vec::new()),
    });
    loaded.as_deref().map_err(|e| anyhow::anyhow!("{e}"))
}

fn env_extra_roots() -> &'static [reqwest::Certificate] {
    extra_roots().unwrap_or_else(|e| {
        tracing::error!(error = %e, "Trusting no extra CA upstream");
        &[]
    })
}

impl BrokerState {
    /// Record an event. False if it was not recorded and the recorder is
    /// required, in which case the caller must not report success.
    fn log(
        &self,
        kind: EventKind,
        outcome: Outcome,
        agent: &str,
        detail: serde_json::Value,
    ) -> bool {
        let recorded = self
            .events
            .get()
            .is_some_and(|log| log.try_append(kind, outcome, agent, detail).is_ok());
        recorded || !self.recorder_required
    }

    /// The refusal for every request while a required recorder cannot
    /// write.
    fn recorder_unavailable(&self) -> Option<Response<Body>> {
        let healthy = self.events.get().is_some_and(|log| log.healthy());
        (self.recorder_required && !healthy).then(recorder_failed)
    }

    fn is_tripped(&self) -> bool {
        self.tripped.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn budgets(&self) -> &dyn BudgetStore {
        self.budgets.as_deref().unwrap_or(&self.usage)
    }
}

/// The broker. Configure it with the `with_*` methods before binding it.
pub struct EgressBroker {
    state: Arc<BrokerState>,
}

impl EgressBroker {
    pub fn new(usage: UsageStore) -> Self {
        Self::with_scheme(usage, "https")
    }

    /// For tests only: forwards upstream over plain HTTP so a test can stand
    /// in a local upstream. Never use this outside tests; real brokers always
    /// use TLS.
    pub fn new_insecure_for_tests(usage: UsageStore) -> Self {
        Self::with_scheme(usage, "http")
    }

    fn with_scheme(usage: UsageStore, upstream_scheme: &'static str) -> Self {
        if let Err(e) = usage.preload() {
            tracing::error!(error = %e, "Could not load recorded usage; budgets start from zero");
        }
        let destinations = Arc::new(destination::Destinations::from_env().unwrap_or_else(|e| {
            tracing::error!(error = %e, "Ignoring the private egress allowance");
            destination::Destinations::default()
        }));
        // Test brokers reach loopback upstreams by design.
        let guard = (upstream_scheme == "https").then_some(&destinations);
        Self {
            state: Arc::new(BrokerState {
                attribution: attribution::Attribution::default(),
                wires: RwLock::default(),
                usage,
                budgets: None,
                client: upstream_client(&[], env_extra_roots(), guard),
                upstream_scheme,
                destinations: destinations.clone(),
                events: OnceLock::new(),
                replay: OnceLock::new(),
                metrics: Arc::new(BrokerMetrics::new()),
                auth_token: None,
                control_token: None,
                metrics_auth: false,
                tripped: Arc::new(AtomicBool::new(false)),
                tool_endpoints: HashMap::new(),
                max_body_bytes: max_body_bytes_from(
                    std::env::var("QONTAIN_MAX_REQUEST_BYTES").ok().as_deref(),
                ),
                in_flight: Arc::default(),
                tunnels: Arc::default(),
                tunnel_idle: proxy::DEFAULT_TUNNEL_IDLE,
                tunnel_max: proxy::DEFAULT_TUNNEL_MAX,
                recorder_required: std::env::var("QONTAIN_RECORDER_REQUIRED")
                    .is_ok_and(|v| v == "1"),
                rates: rate::RateLimits::default(),
                prices: Arc::default(),
                resolve_overrides: Vec::new(),
            }),
        }
    }

    /// For tests only, on a broker from [`Self::new_insecure_for_tests`]:
    /// send requests for `host` (a provider's name, say) to `addr`'s IP
    /// instead of resolving it, so a local upstream can stand in for it.
    /// The port still comes from the egress URL (`/egress/{host}:{port}`).
    pub fn with_test_resolution(mut self, host: &str, addr: SocketAddr) -> Self {
        let state = self.configure();
        assert_eq!(
            state.upstream_scheme, "http",
            "test resolution is only for insecure test brokers"
        );
        state.resolve_overrides.push((host.to_string(), addr));
        state.client = upstream_client(&state.resolve_overrides, env_extra_roots(), None);
        self
    }

    fn configure(&mut self) -> &mut BrokerState {
        Arc::get_mut(&mut self.state).expect("configure the broker before serving it")
    }

    /// Require the broker token on egress, channels and tools, presented as
    /// `X-Qontain-Token` or as `Authorization: Bearer`. An empty token means
    /// no auth, so an empty environment variable cannot create a broker
    /// nobody can authenticate to.
    pub fn with_auth_token(mut self, token: Option<String>) -> Self {
        self.configure().auth_token = token.filter(|t| !t.is_empty());
        self
    }

    /// The operator credential for changing the circuit breaker. Never given
    /// to agents; without it the breaker cannot be changed over HTTP.
    pub fn with_control_token(mut self, token: Option<String>) -> Self {
        self.configure().control_token = token.filter(|t| !t.is_empty());
        self
    }

    /// Also require the broker token on `/metrics` (default off, so scraping
    /// works unchanged). No effect unless an auth token is set.
    pub fn with_metrics_auth(mut self, require: bool) -> Self {
        self.configure().metrics_auth = require;
        self
    }

    /// The host-side HTTP endpoint serving a tool. Tools without one fall
    /// back to the `QONTAIN_TOOL_<NAME>` environment variable.
    pub fn with_tool_endpoint(mut self, tool: &str, endpoint: &str) -> Self {
        self.configure()
            .tool_endpoints
            .insert(tool.to_string(), endpoint.to_string());
        self
    }

    /// Ceiling for request bodies and buffered tool/channel responses.
    pub fn with_max_body_bytes(mut self, bytes: usize) -> Self {
        self.configure().max_body_bytes = bytes.max(1);
        self
    }

    /// How long a CONNECT tunnel may sit idle, and stay open at all
    /// (defaults 5 minutes and 1 hour).
    pub fn with_tunnel_timeouts(
        mut self,
        idle: std::time::Duration,
        max: std::time::Duration,
    ) -> Self {
        let state = self.configure();
        state.tunnel_idle = idle;
        state.tunnel_max = max;
        self
    }

    /// Refuse requests, with 503, whose events the flight recorder cannot
    /// write. Default: `QONTAIN_RECORDER_REQUIRED=1`.
    pub fn with_recorder_required(mut self, required: bool) -> Self {
        self.configure().recorder_required = required;
        self
    }

    /// Charge at these prices: overrides over the compiled-in table.
    pub fn with_prices(mut self, prices: crate::network::provider::prices::Prices) -> Self {
        self.configure().prices = Arc::new(prices);
        self
    }

    /// Admit against `budgets` instead of this broker's usage ledger, e.g.
    /// leases on budgets shared with other brokers. The ledger still records
    /// all usage.
    pub fn with_budget_store(mut self, budgets: Arc<dyn BudgetStore>) -> Self {
        self.configure().budgets = Some(budgets);
        self
    }

    /// Admit egress against an aggregate cost ceiling over `agents` as well
    /// as their budgets: a request whose estimate, with the agents'
    /// recorded cost and live reservations, would pass `ceiling` trips the
    /// circuit breaker and is refused. For admission against this broker's
    /// ledger; shared budgets lease the ceiling instead (see
    /// [`crate::state::budget_store::LeasedBudgets::connect`]).
    pub fn with_cost_ceiling<S: Into<String>>(
        mut self,
        agents: impl IntoIterator<Item = S>,
        ceiling: f64,
    ) -> Self {
        self.configure().usage.set_cost_ceiling(agents, ceiling);
        self
    }

    /// Answer egress from a recording instead of the live upstream.
    pub fn with_replay(mut self, cache: ReplayCache) -> Self {
        let _ = self.configure().replay.set(cache);
        self
    }

    pub fn metrics(&self) -> Arc<BrokerMetrics> {
        self.state.metrics.clone()
    }

    /// The circuit-breaker flag. Storing `true` makes the broker deny every
    /// protected request with 503.
    pub fn breaker(&self) -> Arc<AtomicBool> {
        self.state.tripped.clone()
    }

    /// This broker's usage store.
    pub fn usage(&self) -> &UsageStore {
        &self.state.usage
    }

    /// Attach the flight recorder. Only the first log attached is used.
    pub async fn attach_event_log(&self, log: Arc<EventLog>) {
        if self.state.events.set(log).is_err() {
            tracing::warn!("A flight recorder is already attached; ignoring another");
        }
    }

    /// Declare an allowed agent-to-agent wire. Each (agent, channel) has one
    /// destination; declaring a second is an error.
    pub async fn try_add_wire(&self, wire: Wire) -> Result<()> {
        let key = (wire.from_agent.clone(), wire.channel.clone());
        let mut wires = self.state.wires.write().await;
        if let Some(existing) = wires.get(&key) {
            anyhow::bail!(
                "Channel '{}.{}' is already wired to '{}'",
                wire.from_agent,
                wire.channel,
                existing.to_agent
            );
        }
        wires.insert(key, wire);
        Ok(())
    }

    /// Register (or replace) an agent's policy, keyed by its source IPs. The
    /// agent's previous addresses stop being attributed to it. An address
    /// another agent already holds is refused.
    pub async fn try_register(&self, policy: AgentPolicy) -> Result<()> {
        self.state.attribution.register(policy).await
    }

    pub async fn unregister(&self, agent_name: &str) {
        self.state.attribution.unregister(agent_name).await;
    }

    /// Announce an agent whose policy is registered once its address is
    /// known. Until the returned guard is dropped (whether or not the agent
    /// started), requests from unknown addresses wait for registrations
    /// instead of being refused.
    pub fn expect_registration(&self) -> RegistrationGuard {
        RegistrationGuard::new(self.state.clone())
    }

    /// Bind a TCP listener. Returns the bound address (useful with port 0).
    pub async fn bind(&self, addr: SocketAddr) -> Result<(SocketAddr, BoundBroker)> {
        let listener = tokio::net::TcpListener::bind(addr).await?;
        let local = listener.local_addr()?;
        tracing::info!(%local, "Egress broker listening");
        Ok((
            local,
            BoundBroker {
                listener,
                router: self.make_service(),
            },
        ))
    }

    /// Serve one agent on a Unix socket. Every request on it is attributed
    /// to `attributed_as`, the address that agent's policy is registered
    /// under. Used where agents have no IP of their own (macOS microVMs).
    /// The socket is private to the user (0600); an existing socket at
    /// `path` is replaced, anything else there is an error.
    pub async fn bind_unix(
        &self,
        path: &std::path::Path,
        attributed_as: SocketAddr,
    ) -> Result<BoundUnixBroker> {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        if let Some(dir) = path.parent() {
            crate::state::paths::create_private_dir(dir)?;
        }
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(path)?,
            Ok(_) => anyhow::bail!(
                "Refusing to replace {}: it exists and is not a socket",
                path.display()
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let inner = tokio::net::UnixListener::bind(path)?;
        std::fs::set_permissions(
            path,
            std::fs::Permissions::from_mode(crate::state::paths::PRIVATE_FILE_MODE),
        )?;
        tracing::info!(path = %path.display(), %attributed_as, "Egress broker listening on unix socket");
        Ok(BoundUnixBroker {
            listener: AttributedUnixListener {
                inner,
                addr: attributed_as,
            },
            router: self.make_service(),
        })
    }

    fn make_service(&self) -> Service {
        use axum::routing::{any, get, post};
        axum::Router::new()
            .route("/healthz", get(|| async { "ok" }))
            .route("/metrics", get(control::handle_metrics))
            .route(
                "/control/breaker",
                get(control::handle_breaker_get).post(control::handle_breaker_post),
            )
            .route("/egress/{host}/{*path}", any(egress::handle_egress))
            .route("/egress/{host}", any(egress::handle_egress_root))
            .route("/egress/{host}/", any(egress::handle_egress_root))
            .route("/channels/{channel}", post(channels::handle_channel))
            .route("/tools/{tool}", post(tools::handle_tool))
            .layer(axum::extract::DefaultBodyLimit::max(
                self.state.max_body_bytes,
            ))
            .layer(axum::middleware::from_fn_with_state(
                self.state.clone(),
                proxy::intercept,
            ))
            .with_state(self.state.clone())
            .into_make_service_with_connect_info::<SocketAddr>()
    }
}

type Service =
    axum::extract::connect_info::IntoMakeServiceWithConnectInfo<axum::Router, SocketAddr>;

/// A broker bound to one agent's Unix socket; see `EgressBroker::bind_unix`.
pub struct BoundUnixBroker {
    listener: AttributedUnixListener,
    router: Service,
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
    router: Service,
}

impl BoundBroker {
    pub async fn serve(self) -> Result<()> {
        use axum::serve::ListenerExt;
        // Without it, Nagle's algorithm and delayed ACKs add ~40 ms to every
        // small response.
        let listener = self.listener.tap_io(|stream| {
            if let Err(e) = stream.set_nodelay(true) {
                tracing::debug!(error = %e, "Cannot set TCP_NODELAY on a broker connection");
            }
        });
        axum::serve(listener, self.router).await?;
        Ok(())
    }
}

/// A short id for one broker request, threaded through its log lines and
/// flight-recorder events.
fn next_req_id() -> String {
    format!("req-{}", uuid::Uuid::new_v4().simple())
}

fn deny(status: StatusCode, message: &str) -> Response<Body> {
    deny_body(
        status,
        serde_json::json!({"error": {"type": "qontain_egress_denied", "message": message}}),
    )
}

fn recorder_failed() -> Response<Body> {
    deny(
        StatusCode::SERVICE_UNAVAILABLE,
        "flight recorder unavailable: this broker refuses what it cannot record \
         (QONTAIN_RECORDER_REQUIRED=1)",
    )
}

fn deny_with_detail(
    status: StatusCode,
    message: &str,
    detail: serde_json::Value,
) -> Response<Body> {
    deny_body(
        status,
        serde_json::json!({
            "error": {"type": "qontain_egress_denied", "message": message, "detail": detail}
        }),
    )
}

fn deny_body(status: StatusCode, body: serde_json::Value) -> Response<Body> {
    let mut response = Response::new(Body::from(body.to_string()));
    *response.status_mut() = status;
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    response
}

/// Add `{name}_sha256` of the whole body to an event's detail and, under
/// `record: full`, its first [`MAX_RECORDED_BODY`] bytes as `{name}_body`
/// (with a held credential redacted) and `{name}_truncated`.
fn record_body(
    detail: &mut serde_json::Value,
    name: &str,
    body: &[u8],
    mode: RecordMode,
    credential: Option<&Credential>,
) {
    let Some(map) = detail.as_object_mut() else {
        return;
    };
    map.insert(
        format!("{name}_sha256"),
        crate::state::events::sha256_hex(body).into(),
    );
    if mode.is_full() {
        let head = String::from_utf8_lossy(&body[..body.len().min(MAX_RECORDED_BODY)]);
        let head = match credential {
            Some(c) => c.redact(&head).into_owned(),
            None => head.into_owned(),
        };
        map.insert(format!("{name}_body"), head.into());
        map.insert(
            format!("{name}_truncated"),
            (body.len() > MAX_RECORDED_BODY).into(),
        );
    }
}

/// Copy `extra`'s fields into `detail`.
fn merge(detail: &mut serde_json::Value, extra: &serde_json::Value) {
    if let (Some(detail), Some(extra)) = (detail.as_object_mut(), extra.as_object()) {
        detail.extend(extra.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
}

/// Why a buffered relay (tool backend, destination agent) failed.
#[derive(Debug)]
enum RelayError {
    TooLarge,
    Read(reqwest::Error),
}

impl std::fmt::Display for RelayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RelayError::TooLarge => f.write_str("response exceeded the size limit"),
            RelayError::Read(e) => write!(f, "response could not be read: {e}"),
        }
    }
}

/// Read a response body of at most `limit` bytes.
async fn read_capped(
    response: reqwest::Response,
    limit: usize,
) -> std::result::Result<axum::body::Bytes, RelayError> {
    use futures_util::StreamExt;
    if response
        .content_length()
        .is_some_and(|len| len > limit as u64)
    {
        return Err(RelayError::TooLarge);
    }
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(RelayError::Read)?;
        if body.len() + chunk.len() > limit {
            return Err(RelayError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body.into())
}

fn relay_failed(error: &RelayError, what: &str) -> Response<Body> {
    match error {
        RelayError::TooLarge => deny(
            StatusCode::BAD_GATEWAY,
            &format!("{what} response exceeded the broker's size limit"),
        ),
        RelayError::Read(_) => deny(
            StatusCode::BAD_GATEWAY,
            &format!("{what} response could not be read"),
        ),
    }
}

/// A buffered response with the upstream status and content type.
fn relay(
    status: StatusCode,
    content_type: Option<axum::http::HeaderValue>,
    body: axum::body::Bytes,
) -> Response<Body> {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    if let Some(ct) = content_type {
        response
            .headers_mut()
            .insert(axum::http::header::CONTENT_TYPE, ct);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_ceiling_comes_from_the_environment_value_or_the_default() {
        assert_eq!(max_body_bytes_from(None), DEFAULT_MAX_BODY_BYTES);
        assert_eq!(max_body_bytes_from(Some("1048576")), 1_048_576);
        assert_eq!(max_body_bytes_from(Some("0")), DEFAULT_MAX_BODY_BYTES);
        assert_eq!(max_body_bytes_from(Some("lots")), DEFAULT_MAX_BODY_BYTES);
    }

    #[tokio::test]
    async fn denials_are_valid_json_whatever_the_message() {
        let response = deny(StatusCode::FORBIDDEN, "quote \" and \\ backslash");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["error"]["message"], "quote \" and \\ backslash");
    }

    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/tls")
            .join(name)
    }

    /// A TLS server for `localhost` with a certificate from the test CA,
    /// answering one request per connection.
    async fn tls_server() -> SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::rustls::pki_types::pem::PemObject;
        use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
        let certs: Vec<CertificateDer> = CertificateDer::pem_file_iter(fixture("test-server.pem"))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_file(fixture("test-server.key")).unwrap();
        let config = tokio_rustls::rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut buf = [0u8; 4096];
                    let _ = tls.read(&mut buf).await;
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                        )
                        .await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn an_extra_ca_bundle_is_trusted_upstream() {
        let addr = tls_server().await;
        let url = format!("https://localhost:{}/", addr.port());
        let resolve = [("localhost".to_string(), addr)];

        let without = upstream_client(&resolve, &[], None);
        assert!(
            without.get(&url).send().await.is_err(),
            "the test CA is not a public or system root"
        );
        let roots = load_ca_bundle(&fixture("test-ca.pem")).unwrap();
        assert_eq!(roots.len(), 1);
        let with = upstream_client(&resolve, &roots, None);
        let response = with.get(&url).send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.text().await.unwrap(), "ok");
    }

    #[test]
    fn ca_bundles_must_hold_certificates() {
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("empty.pem");
        std::fs::write(&empty, "not a certificate\n").unwrap();
        let err = load_ca_bundle(&empty).unwrap_err().to_string();
        assert!(err.contains(EXTRA_CA_ENV), "{err}");
        assert!(load_ca_bundle(&dir.path().join("missing.pem")).is_err());
        let two = dir.path().join("two.pem");
        let ca = std::fs::read_to_string(fixture("test-ca.pem")).unwrap();
        std::fs::write(&two, format!("{ca}{ca}")).unwrap();
        assert_eq!(load_ca_bundle(&two).unwrap().len(), 2);
    }

    #[test]
    fn request_ids_are_unique() {
        let ids: std::collections::HashSet<_> = (0..1000).map(|_| next_req_id()).collect();
        assert_eq!(ids.len(), 1000);
    }
}
