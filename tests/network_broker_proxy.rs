//! Forward-proxy mode (src/network/broker/proxy.rs): CONNECT tunnels to
//! allowlisted hosts only, never to private addresses or around a
//! provider's metering, with the broker token, a per-agent cap and one
//! flight-recorder event per tunnel; and absolute-form plain-HTTP requests
//! handled as egress.

mod common {
    pub mod logs;
    pub mod network;
    pub mod refused_connections;
    pub mod upstreams;
}

use base64::Engine;
use common::network::{
    AGENT, BrokerFiles, LOOPBACK_ANY_PORT, LOOPBACK_IP, serve_upstream, wait_until,
};
use common::refused_connections::RefusingPort;
use common::upstreams::{RecordingUpstream, Reply};
use qontain::network::broker::{
    AgentPolicy, Credential, EgressBroker, ReplayCache, ReplayMode, UNKNOWN_AGENT,
};
use qontain::spec::Budget;
use qontain::state::events::{Event, EventKind, Outcome};
use rstest::rstest;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const ECHO: &str = "echo.test";
const ANTHROPIC: &str = "api.anthropic.com";
const MIRROR: &str = "mirror.test";
/// Replaced by the echo upstream's port in allowlist entries and targets.
const PORT: &str = "{port}";
const BROKER_TOKEN: &str = "s3cret";
/// The user name proxy clients put in front of the token.
const PROXY_USER: &str = "qontain";
const IDLE_TIMEOUT: Duration = Duration::from_millis(200);
const MAX_TUNNEL_LIFETIME: Duration = Duration::from_secs(30);
/// How long a read the test expects to complete may take.
const READ_DEADLINE: Duration = Duration::from_secs(5);
const SPEND_LIMIT: &str = "max_cost_usd: 5";
const NO_SPEND_LIMIT: &str = "max_tool_calls: 3";

/// A TCP upstream that echoes whatever it reads.
async fn echo() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind(LOOPBACK_ANY_PORT)
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = socket.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

/// A plain-HTTP upstream answering every request with its path.
async fn path_echo_upstream() -> SocketAddr {
    serve_upstream(
        axum::Router::new().fallback(|uri: axum::http::Uri| async move {
            format!("you asked for {}", uri.path())
        }),
    )
    .await
}

#[derive(Default)]
struct Setup {
    /// Allowlist entries, with [`PORT`] standing for the echo port.
    allowed: Vec<&'static str>,
    budget: Option<&'static str>,
    credentials: Vec<Credential>,
    token: Option<&'static str>,
    idle: Option<Duration>,
    /// What [`ECHO`] and [`ANTHROPIC`] resolve to instead of an echo upstream.
    upstream: Option<SocketAddr>,
    /// Register the agent under this address instead of loopback.
    agent_ip: Option<&'static str>,
    replaying: bool,
    max_body_bytes: Option<usize>,
}

struct Proxy {
    addr: SocketAddr,
    upstream: SocketAddr,
    broker: EgressBroker,
    files: BrokerFiles,
}

/// A broker resolving [`ECHO`] and [`ANTHROPIC`] to a local echo upstream.
async fn start(setup: Setup) -> Proxy {
    let upstream = match setup.upstream {
        Some(upstream) => upstream,
        None => echo().await,
    };
    let files = BrokerFiles::new();
    let mut broker = files
        .broker()
        .await
        .with_test_resolution(ECHO, upstream)
        .with_test_resolution(ANTHROPIC, upstream)
        .with_auth_token(setup.token.map(String::from));
    if let Some(idle) = setup.idle {
        broker = broker.with_tunnel_timeouts(idle, MAX_TUNNEL_LIFETIME);
    }
    if setup.replaying {
        broker = broker.with_replay(ReplayCache::from_events(&[], ReplayMode::Strict));
    }
    if let Some(bytes) = setup.max_body_bytes {
        broker = broker.with_max_body_bytes(bytes);
    }
    let port = upstream.port().to_string();
    broker
        .try_register(AgentPolicy {
            agent_name: AGENT.into(),
            source_ips: vec![setup.agent_ip.unwrap_or(LOOPBACK_IP).into()],
            allowed_hosts: setup
                .allowed
                .iter()
                .map(|h| h.replace(PORT, &port))
                .collect(),
            budget: setup.budget.map(budget),
            credentials: setup.credentials,
            ..Default::default()
        })
        .await
        .unwrap();
    let (addr, bound) = broker.bind(LOOPBACK_ANY_PORT).await.unwrap();
    tokio::spawn(bound.serve());
    Proxy {
        addr,
        upstream,
        broker,
        files,
    }
}

fn budget(yaml: &str) -> Budget {
    let budget: Budget = serde_yaml::from_str(yaml).unwrap();
    budget.validate().unwrap();
    budget
}

impl Proxy {
    /// `target` with [`PORT`] replaced by the echo port.
    fn target(&self, target: &str) -> String {
        target.replace(PORT, &self.upstream.port().to_string())
    }

    fn events(&self) -> Vec<Event> {
        self.files.events()
    }

    fn tunnels(&self) -> Vec<Event> {
        self.events()
            .into_iter()
            .filter(|e| e.kind == EventKind::Tunnel)
            .collect()
    }

    /// The tunnel event, once the tunnel has closed and recorded it.
    async fn tunnel_event(&self) -> Event {
        wait_until("the tunnel is recorded", || !self.tunnels().is_empty()).await;
        self.tunnels().remove(0)
    }

    fn last_denial(&self) -> Event {
        let e = self.events().pop().expect("an event");
        assert_eq!(e.kind, EventKind::EgressDenied, "{e:?}");
        e
    }

    async fn connect(&self, target: &str, extra: &str) -> (u16, String, tokio::net::TcpStream) {
        let mut stream = tokio::net::TcpStream::connect(self.addr).await.unwrap();
        let (status, head) = connect_on(&mut stream, &self.target(target), extra).await;
        (status, head, stream)
    }

    fn http_client(&self) -> reqwest::Client {
        reqwest::Client::builder()
            .proxy(reqwest::Proxy::http(format!("http://{}", self.addr)).unwrap())
            .build()
            .unwrap()
    }
}

/// Send a CONNECT on `stream`; the status and the response head.
async fn connect_on<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    target: &str,
    extra: &str,
) -> (u16, String) {
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{extra}\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await.unwrap() == 0 {
            break;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, head)
}

/// The rest of a refused CONNECT's response.
async fn body_of(mut stream: tokio::net::TcpStream) -> String {
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(READ_DEADLINE, stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

/// Send `msg` through a tunnel and check it comes back.
async fn ping<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, msg: &[u8]) {
    stream.write_all(msg).await.unwrap();
    let mut back = vec![0u8; msg.len()];
    tokio::time::timeout(READ_DEADLINE, stream.read_exact(&mut back))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back, msg);
}

fn proxy_authorization(user_and_token: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(user_and_token);
    format!("Proxy-Authorization: Basic {encoded}\r\n")
}

#[tokio::test]
async fn an_allowlisted_host_is_tunnelled_and_recorded() {
    let (logs, _logging) = common::logs::capture();
    let proxy = start(Setup {
        allowed: vec!["echo.test:{port}"],
        ..Default::default()
    })
    .await;
    let first = b"hello through the broker";
    let second = b"again";

    let (status, head, mut stream) = proxy.connect("echo.test:{port}", "").await;
    assert_eq!(status, 200, "{head}");
    ping(&mut stream, first).await;
    ping(&mut stream, second).await;
    stream.shutdown().await.unwrap();
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty());

    let carried = first.len() + second.len();
    let e = proxy.tunnel_event().await;
    assert_eq!(e.agent, AGENT);
    assert_eq!(e.outcome(), Some(Outcome::Ok));
    assert_eq!(e.detail["host"], ECHO);
    assert_eq!(e.detail["port"], proxy.upstream.port());
    assert_eq!(e.detail["resolved_ip"], LOOPBACK_IP);
    assert_eq!(e.detail["bytes_up"], carried);
    assert_eq!(e.detail["bytes_down"], carried);
    assert_eq!(e.detail["end"], "closed");
    assert!(e.detail["duration_ms"].is_u64());
    let metrics = proxy.broker.metrics().render_prometheus();
    assert!(metrics.contains("qontain_tunnels_total 1"), "{metrics}");
    assert!(
        metrics.contains(&format!("qontain_tunnel_bytes_total {}", 2 * carried)),
        "{metrics}"
    );
    let closed = logs.lines_with("Tunnel closed");
    assert_eq!(closed.len(), 1, "{}", logs.text());
    for field in [
        format!("agent={AGENT}"),
        format!("bytes_up={carried}"),
        format!("bytes_down={carried}"),
        "end=\"closed\"".to_string(),
    ] {
        assert!(closed[0].contains(&field), "{field}: {closed:?}");
    }
}

#[rstest]
#[case::unlisted_host(
    "elsewhere.test:443",
    403,
    Some("allowlist"),
    "not_in_allowlist",
    Outcome::DeniedNotInAllowlist
)]
#[case::bare_entry_on_another_port(
    "echo.test:{port}",
    403,
    Some("only port 443"),
    "port_not_allowed",
    Outcome::DeniedNotInAllowlist
)]
#[case::unlisted_host_on_another_port(
    "elsewhere.test:8443",
    403,
    Some("allowlist"),
    "not_in_allowlist",
    Outcome::DeniedNotInAllowlist
)]
#[case::no_port("no-port.test", 400, None, "invalid_host", Outcome::DeniedInvalidHost)]
#[tokio::test]
async fn targets_the_allowlist_does_not_cover_are_refused_and_recorded(
    #[case] target: &str,
    #[case] status: u16,
    #[case] message: Option<&str>,
    #[case] reason: &str,
    #[case] outcome: Outcome,
) {
    let proxy = start(Setup {
        allowed: vec![ECHO],
        ..Default::default()
    })
    .await;

    let (got, head, stream) = proxy.connect(target, "").await;

    assert_eq!(got, status, "{head}");
    if let Some(message) = message {
        let body = body_of(stream).await;
        assert!(body.contains(message), "{body}");
    }
    let denied = proxy.last_denial();
    assert_eq!(denied.detail["reason"], reason);
    assert_eq!(denied.detail["method"], "CONNECT");
    assert_eq!(denied.outcome(), Some(outcome));
    assert!(proxy.tunnels().is_empty(), "something was tunnelled");
}

#[rstest]
#[case::under_a_spend_limit(Some(SPEND_LIMIT), false, Outcome::DeniedBudget)]
#[case::with_a_broker_held_credential(None, true, Outcome::DeniedNotAllowed)]
#[tokio::test]
async fn provider_hosts_are_not_tunnelled_around_a_budget_or_credential(
    #[case] budget: Option<&'static str>,
    #[case] holds_credential: bool,
    #[case] outcome: Outcome,
) {
    let credentials = if holds_credential {
        vec![Credential::new(ANTHROPIC, "x-api-key", "sk-held").unwrap()]
    } else {
        vec![]
    };
    let proxy = start(Setup {
        allowed: vec!["api.anthropic.com:{port}"],
        budget,
        credentials,
        ..Default::default()
    })
    .await;

    let (status, head, stream) = proxy.connect("api.anthropic.com:{port}", "").await;

    assert_eq!(status, 403, "{head}");
    let body = body_of(stream).await;
    assert!(body.contains("base URL"), "{body}");
    let denied = proxy.last_denial();
    assert_eq!(denied.detail["reason"], "provider_not_tunnelled");
    assert_eq!(denied.outcome(), Some(outcome));
    assert!(proxy.tunnels().is_empty(), "something was tunnelled");
}

#[tokio::test]
async fn a_provider_host_is_tunnelled_when_there_is_nothing_to_bypass() {
    let proxy = start(Setup {
        allowed: vec!["api.anthropic.com:{port}"],
        budget: Some(NO_SPEND_LIMIT),
        ..Default::default()
    })
    .await;

    let (status, head, mut stream) = proxy.connect("api.anthropic.com:{port}", "").await;

    assert_eq!(status, 200, "{head}");
    ping(&mut stream, b"ok").await;
}

#[rstest]
#[case::name_resolving_to_loopback("localhost:{port}")]
#[case::loopback_literal("127.0.0.1:{port}")]
#[case::instance_metadata("169.254.169.254")]
#[case::private_network("10.200.0.1")]
#[tokio::test]
async fn names_and_addresses_that_are_private_are_refused(#[case] entry: &'static str) {
    let proxy = start(Setup {
        allowed: vec![entry],
        ..Default::default()
    })
    .await;
    let target = if entry.contains(':') {
        entry.to_string()
    } else {
        format!("{entry}:443")
    };

    let (status, head, stream) = proxy.connect(&target, "").await;

    assert_eq!(status, 403, "{head}");
    let body = body_of(stream).await;
    assert!(body.contains("private"), "{body}");
    let denied = proxy.last_denial();
    assert_eq!(denied.detail["reason"], "private_address");
    assert_eq!(denied.outcome(), Some(Outcome::DeniedInvalidHost));
    assert!(proxy.tunnels().is_empty(), "something was tunnelled");
}

#[rstest]
#[case::none(String::new(), 407)]
#[case::wrong_basic(proxy_authorization("qontain:nope"), 407)]
#[case::right_basic(proxy_authorization(&format!("{PROXY_USER}:{BROKER_TOKEN}")), 200)]
#[case::dedicated_header(format!("X-Qontain-Token: {BROKER_TOKEN}\r\n"), 200)]
#[tokio::test]
async fn the_broker_token_is_required_to_open_a_tunnel_when_set(
    #[case] credential: String,
    #[case] status: u16,
) {
    let proxy = start(Setup {
        allowed: vec!["echo.test:{port}"],
        token: Some(BROKER_TOKEN),
        ..Default::default()
    })
    .await;

    let (got, head, mut stream) = proxy.connect("echo.test:{port}", &credential).await;

    assert_eq!(got, status, "{head}");
    if status == 200 {
        ping(&mut stream, b"authenticated").await;
    } else {
        assert!(
            head.to_ascii_lowercase()
                .contains("proxy-authenticate: basic"),
            "{head}"
        );
    }
}

#[tokio::test]
async fn open_tunnels_are_capped_per_agent() {
    let proxy = start(Setup {
        allowed: vec!["echo.test:{port}"],
        budget: Some("max_tool_calls: 3\nmax_concurrent_requests: 1"),
        ..Default::default()
    })
    .await;
    let (status, _, mut first) = proxy.connect("echo.test:{port}", "").await;
    assert_eq!(status, 200);
    ping(&mut first, b"one").await;

    let (status, _, second) = proxy.connect("echo.test:{port}", "").await;
    assert_eq!(status, 429);
    assert!(body_of(second).await.contains("too many open tunnels"));
    assert_eq!(proxy.last_denial().detail["reason"], "concurrency_limit");

    drop(first);
    proxy.tunnel_event().await;
    let (status, _, mut third) = proxy.connect("echo.test:{port}", "").await;
    assert_eq!(status, 200, "the slot is free once the tunnel closed");
    ping(&mut third, b"three").await;
}

#[tokio::test]
async fn idle_tunnels_are_closed() {
    let proxy = start(Setup {
        allowed: vec!["echo.test:{port}"],
        idle: Some(IDLE_TIMEOUT),
        ..Default::default()
    })
    .await;
    let (status, _, mut stream) = proxy.connect("echo.test:{port}", "").await;
    assert_eq!(status, 200);
    ping(&mut stream, b"x").await;

    let mut rest = Vec::new();
    tokio::time::timeout(READ_DEADLINE, stream.read_to_end(&mut rest))
        .await
        .expect("the broker closes an idle tunnel")
        .unwrap();
    assert_eq!(proxy.tunnel_event().await.detail["end"], "idle_timeout");
}

#[tokio::test]
async fn tunnels_work_on_an_agent_unix_socket() {
    let proxy = start(Setup {
        allowed: vec!["echo.test:{port}"],
        ..Default::default()
    })
    .await;
    let socket = proxy.files.dir.path().join("agent.sock");
    let bound = proxy
        .broker
        .bind_unix(&socket, SocketAddr::new(LOOPBACK_IP.parse().unwrap(), 0))
        .await
        .unwrap();
    tokio::spawn(bound.serve());

    let mut stream = tokio::net::UnixStream::connect(&socket).await.unwrap();
    let (status, head) = connect_on(&mut stream, &proxy.target("echo.test:{port}"), "").await;
    assert_eq!(status, 200, "{head}");
    ping(&mut stream, b"over the socket").await;
    drop(stream);

    assert_eq!(proxy.tunnel_event().await.agent, AGENT);
}

#[tokio::test]
async fn plain_http_proxy_requests_are_handled_as_egress() {
    let upstream = path_echo_upstream().await;
    let files = BrokerFiles::new();
    let broker = files.broker().await.with_test_resolution(MIRROR, upstream);
    broker
        .try_register(AgentPolicy {
            agent_name: AGENT.into(),
            source_ips: vec![LOOPBACK_IP.into()],
            allowed_hosts: vec![format!("{MIRROR}:{}", upstream.port())],
            ..Default::default()
        })
        .await
        .unwrap();
    let (addr, bound) = broker.bind(LOOPBACK_ANY_PORT).await.unwrap();
    tokio::spawn(bound.serve());
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::http(format!("http://{addr}")).unwrap())
        .build()
        .unwrap();
    let mirror = format!("http://{MIRROR}:{}", upstream.port());

    let r = client
        .get(format!("{mirror}/simple/pkg/"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "you asked for /simple/pkg/");
    let r = client
        .get(format!("{mirror}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.text().await.unwrap(),
        "you asked for /healthz",
        "a path matching a broker route is still the upstream's"
    );
    let r = client
        .get("http://elsewhere.test/healthz")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    let recorded = files.events();
    let egress: Vec<_> = recorded
        .iter()
        .filter(|e| e.kind == EventKind::Egress)
        .collect();
    assert_eq!(egress.len(), 2, "{recorded:?}");
    assert_eq!(egress[0].detail["path"], "simple/pkg/");
    let denied = recorded.last().unwrap();
    assert_eq!(denied.kind, EventKind::EgressDenied);
    assert_eq!(denied.detail["reason"], "not_in_allowlist");
}

#[rstest]
#[case::by_address(false)]
#[case::by_localhost(true)]
#[tokio::test]
async fn proxy_form_requests_to_the_broker_itself_are_served_by_the_broker(
    #[case] by_localhost: bool,
) {
    // busybox wget honours HTTP_PROXY but not NO_PROXY, so it asks the
    // broker for the broker's own address in proxy form.
    let proxy = start(Setup::default()).await;
    let host = if by_localhost {
        format!("localhost:{}", proxy.addr.port())
    } else {
        proxy.addr.to_string()
    };
    let client = proxy.http_client();

    let r = client
        .get(format!("http://{host}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let r = client
        .get(format!("http://{host}/egress/example.com/x"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403, "an unlisted host, as without the proxy");
    assert!(
        r.text().await.unwrap().contains("allowlist"),
        "refused by the allowlist, not as a private address"
    );
}

#[tokio::test]
async fn proxy_form_posts_to_the_broker_reach_their_routes() {
    let proxy = start(Setup::default()).await;

    let r = proxy
        .http_client()
        .post(format!("http://{}/tools/lookup", proxy.addr))
        .body("{}")
        .send()
        .await
        .unwrap();

    let status = r.status();
    let body = r.text().await.unwrap();
    assert_eq!(status, 403, "{body}");
    assert!(
        body.contains("tools_allowed"),
        "refused by the tool route's policy check: {body}"
    );
}

#[tokio::test]
async fn a_tunnel_from_an_address_no_agent_is_registered_under_is_refused() {
    const OTHER_AGENT_IP: &str = "10.0.0.7";
    let proxy = start(Setup {
        allowed: vec!["echo.test:{port}"],
        agent_ip: Some(OTHER_AGENT_IP),
        ..Default::default()
    })
    .await;

    let (status, head, stream) = proxy.connect("echo.test:{port}", "").await;

    assert_eq!(status, 403, "{head}");
    assert!(body_of(stream).await.contains("unknown source"));
    let denied = proxy.last_denial();
    assert_eq!(denied.agent, UNKNOWN_AGENT);
    assert_eq!(denied.detail["reason"], "unknown_source");
    assert_eq!(denied.outcome(), Some(Outcome::DeniedUnknownSource));
    assert!(proxy.tunnels().is_empty(), "something was tunnelled");
}

#[tokio::test]
async fn no_tunnel_is_opened_while_replaying_a_recorded_run() {
    let accepted = Arc::new(AtomicBool::new(false));
    let seen = accepted.clone();
    let listener = tokio::net::TcpListener::bind(LOOPBACK_ANY_PORT)
        .await
        .unwrap();
    let upstream = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while listener.accept().await.is_ok() {
            seen.store(true, Ordering::SeqCst);
        }
    });
    let proxy = start(Setup {
        allowed: vec!["echo.test:{port}"],
        upstream: Some(upstream),
        replaying: true,
        ..Default::default()
    })
    .await;

    let (status, head, stream) = proxy.connect("echo.test:{port}", "").await;

    assert_eq!(status, 403, "{head}");
    assert!(body_of(stream).await.contains("replaying"));
    let denied = proxy.last_denial();
    assert_eq!(denied.detail["reason"], "replay");
    assert_eq!(denied.outcome(), Some(Outcome::DeniedNotAllowed));
    assert!(
        !accepted.load(Ordering::SeqCst),
        "the destination was dialled"
    );
}

/// Why a tunnel destination could not be reached.
#[derive(Debug, Clone, Copy)]
enum Unreachable {
    /// A name no resolver knows (`.invalid` never resolves, RFC 6761).
    Unresolvable,
    /// Nothing listens at the address the name resolves to.
    NothingListening,
}

#[rstest]
#[case::the_name_does_not_resolve(Unreachable::Unresolvable, "could not resolve", "resolve_failed")]
#[case::nothing_listens(Unreachable::NothingListening, "could not connect", "connect_failed")]
#[tokio::test]
async fn an_unreachable_destination_is_a_502_recorded_as_a_failed_tunnel(
    #[case] unreachable: Unreachable,
    #[case] message: &str,
    #[case] end: &str,
) {
    const UNRESOLVABLE: &str = "no-such-host.invalid";
    let refusing = RefusingPort::new();
    let nothing_listening = refusing.addr;
    let proxy = start(Setup {
        allowed: vec![UNRESOLVABLE, "echo.test:{port}"],
        upstream: Some(nothing_listening),
        ..Default::default()
    })
    .await;
    let target = match unreachable {
        Unreachable::Unresolvable => format!("{UNRESOLVABLE}:443"),
        Unreachable::NothingListening => "echo.test:{port}".to_string(),
    };

    let (status, head, stream) = proxy.connect(&target, "").await;

    assert_eq!(status, 502, "{head}");
    assert!(body_of(stream).await.contains(message));
    let failed = proxy.tunnel_event().await;
    assert_eq!(failed.outcome(), Some(Outcome::BackendFailed));
    assert_eq!(failed.detail["end"], end);
    assert_eq!(failed.detail["bytes_up"], 0);
    assert_eq!(failed.detail["bytes_down"], 0);
    match unreachable {
        Unreachable::Unresolvable => {
            assert_eq!(failed.detail["host"], UNRESOLVABLE);
            assert!(failed.detail["resolved_ip"].is_null());
        }
        Unreachable::NothingListening => {
            assert_eq!(failed.detail["host"], ECHO);
            assert_eq!(failed.detail["port"], nothing_listening.port());
            assert_eq!(failed.detail["resolved_ip"], LOOPBACK_IP);
        }
    }
    let metrics = proxy.broker.metrics().render_prometheus();
    assert!(
        metrics.contains("qontain_tunnel_upstream_errors_total 1\n"),
        "{metrics}"
    );
    assert!(metrics.contains("qontain_tunnels_total 0\n"), "{metrics}");
}

/// How one side of an open tunnel stops working.
#[derive(Debug, Clone, Copy)]
enum Breakdown {
    /// The destination resets the connection; the client then sends.
    DestinationResets,
    /// The client resets the connection; the destination then answers.
    ClientResets,
    /// The destination never reads what the client keeps sending.
    DestinationStopsReading,
    /// The client never reads what the destination keeps sending.
    ClientStopsReading,
}

/// Chunks written by whichever side floods a tunnel.
const FLOOD_CHUNK: usize = 64 * 1024;
/// What the client sends before a resetting destination resets.
const FIRST_MESSAGE: &[u8] = b"hello";

/// Close `socket` with a reset instead of an orderly shutdown.
#[allow(deprecated)] // tokio deprecates SO_LINGER because a non-zero linger blocks on drop; zero does not.
fn reset_connection(socket: tokio::net::TcpStream) {
    socket.set_linger(Some(Duration::ZERO)).unwrap();
    drop(socket);
}

/// A destination that breaks down as `breakdown` says; `reset` is set once
/// it has reset its connection.
async fn breaking_destination(breakdown: Breakdown, reset: Arc<AtomicBool>) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind(LOOPBACK_ANY_PORT)
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut socket, _)) = listener.accept().await {
            match breakdown {
                Breakdown::DestinationResets => {
                    let reset = reset.clone();
                    tokio::spawn(async move {
                        let mut first = [0u8; FIRST_MESSAGE.len()];
                        let _ = socket.read_exact(&mut first).await;
                        reset_connection(socket);
                        reset.store(true, Ordering::SeqCst);
                    });
                }
                Breakdown::ClientResets => {
                    tokio::spawn(async move {
                        let mut sink = Vec::new();
                        let _ = socket.read_to_end(&mut sink).await;
                        let _ = socket.write_all(b"too late").await;
                        let _ = socket.read(&mut [0u8; 1]).await;
                    });
                }
                Breakdown::DestinationStopsReading => held.push(socket),
                Breakdown::ClientStopsReading => {
                    tokio::spawn(async move {
                        let chunk = vec![b'd'; FLOOD_CHUNK];
                        while socket.write_all(&chunk).await.is_ok() {}
                    });
                }
            }
        }
    });
    addr
}

#[rstest]
#[case::the_destination_resets(Breakdown::DestinationResets, "error")]
#[case::the_client_resets(Breakdown::ClientResets, "error")]
#[case::the_destination_stops_reading(Breakdown::DestinationStopsReading, "idle_timeout")]
#[case::the_client_stops_reading(Breakdown::ClientStopsReading, "idle_timeout")]
#[tokio::test]
async fn a_tunnel_ends_when_a_side_fails_or_stops_taking_data(
    #[case] breakdown: Breakdown,
    #[case] end: &str,
) {
    let reset = Arc::new(AtomicBool::new(false));
    let destination = breaking_destination(breakdown, reset.clone()).await;
    let proxy = start(Setup {
        allowed: vec!["echo.test:{port}"],
        upstream: Some(destination),
        idle: Some(IDLE_TIMEOUT),
        ..Default::default()
    })
    .await;

    let (status, head, mut stream) = proxy.connect("echo.test:{port}", "").await;
    assert_eq!(status, 200, "{head}");
    let _client = match breakdown {
        Breakdown::DestinationResets => {
            stream.write_all(FIRST_MESSAGE).await.unwrap();
            wait_until("the destination has reset", || reset.load(Ordering::SeqCst)).await;
            stream.write_all(b"after the reset").await.unwrap();
            Some(stream)
        }
        Breakdown::ClientResets => {
            reset_connection(stream);
            None
        }
        Breakdown::DestinationStopsReading => {
            tokio::spawn(async move {
                let chunk = vec![b'u'; FLOOD_CHUNK];
                while stream.write_all(&chunk).await.is_ok() {}
            });
            None
        }
        Breakdown::ClientStopsReading => Some(stream),
    };

    let e = proxy.tunnel_event().await;
    assert_eq!(e.detail["end"], end, "{e:?}");
    assert_eq!(e.outcome(), Some(Outcome::Ok));
}

async fn raw_request(proxy: &Proxy, request: &str) -> (u16, String) {
    let mut stream = tokio::net::TcpStream::connect(proxy.addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(READ_DEADLINE, stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    let response = String::from_utf8_lossy(&response).into_owned();
    let status = response
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, response)
}

/// A plain-HTTP proxy request the broker refuses before egress.
#[derive(Debug, Clone, Copy)]
enum ProxyRefusal {
    AnHttpsUrl,
    NoBrokerToken,
    ABodyOverTheLimit,
}

#[rstest]
#[case::an_https_url(ProxyRefusal::AnHttpsUrl, 400, "goes through CONNECT")]
#[case::no_broker_token(ProxyRefusal::NoBrokerToken, 407, "missing or invalid broker token")]
#[case::a_body_over_the_limit(ProxyRefusal::ABodyOverTheLimit, 413, "too large")]
#[tokio::test]
async fn an_absolute_form_request_is_refused_before_egress_when_it_cannot_be_forwarded(
    #[case] refusal: ProxyRefusal,
    #[case] status: u16,
    #[case] message: &str,
) {
    const BODY_LIMIT: usize = 1024;
    let upstream = RecordingUpstream::start(Reply::new("text/plain", "ok")).await;
    let proxy = start(Setup {
        allowed: vec!["echo.test:{port}"],
        upstream: Some(upstream.addr),
        token: matches!(refusal, ProxyRefusal::NoBrokerToken).then_some(BROKER_TOKEN),
        max_body_bytes: Some(BODY_LIMIT),
        ..Default::default()
    })
    .await;
    let target = proxy.target("echo.test:{port}");
    let request = match refusal {
        ProxyRefusal::AnHttpsUrl => {
            format!(
                "GET https://{target}/x HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
            )
        }
        ProxyRefusal::NoBrokerToken => {
            format!("GET http://{target}/x HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n")
        }
        ProxyRefusal::ABodyOverTheLimit => format!(
            "POST http://{target}/x HTTP/1.1\r\nHost: {target}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            2 * BODY_LIMIT,
            "b".repeat(2 * BODY_LIMIT)
        ),
    };

    let (got, response) = raw_request(&proxy, &request).await;

    assert_eq!(got, status, "{response}");
    assert!(response.contains(message), "{response}");
    if let ProxyRefusal::NoBrokerToken = refusal {
        assert!(
            response
                .to_ascii_lowercase()
                .contains("proxy-authenticate: basic"),
            "{response}"
        );
    }
    assert_eq!(upstream.hits(), 0, "the upstream was reached");
    let metrics = proxy.broker.metrics().render_prometheus();
    assert!(
        metrics.contains("qontain_egress_denied_total 1\n"),
        "{metrics}"
    );
    assert!(proxy.events().is_empty(), "{:?}", proxy.events());
}

#[tokio::test]
async fn the_proxy_token_admits_an_absolute_form_request_and_never_reaches_the_upstream() {
    let upstream = RecordingUpstream::start(Reply::new("text/plain", "ok")).await;
    let proxy = start(Setup {
        allowed: vec!["echo.test:{port}"],
        upstream: Some(upstream.addr),
        token: Some(BROKER_TOKEN),
        ..Default::default()
    })
    .await;
    let client = reqwest::Client::builder()
        .proxy(
            reqwest::Proxy::http(format!("http://{}", proxy.addr))
                .unwrap()
                .basic_auth(PROXY_USER, BROKER_TOKEN),
        )
        .build()
        .unwrap();

    let response = client
        .get(format!("http://{}/x", proxy.target("echo.test:{port}")))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "ok");
    let received = upstream.received();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].target, "/x");
    for (name, value) in &received[0].headers {
        let value = value.to_str().unwrap_or_default();
        assert!(!value.contains(BROKER_TOKEN), "{name}: {value}");
        assert_ne!(name.as_str(), "proxy-authorization");
    }
}

#[tokio::test]
async fn a_broker_token_that_cannot_be_a_header_value_is_refused_at_egress() {
    /// Passes proxy authentication, which decodes it from Basic, but cannot
    /// be passed on to egress as a header value.
    const UNSENDABLE_TOKEN: &str = "s3cret\u{7f}";
    let upstream = RecordingUpstream::start(Reply::new("text/plain", "ok")).await;
    let proxy = start(Setup {
        allowed: vec!["echo.test:{port}"],
        upstream: Some(upstream.addr),
        token: Some(UNSENDABLE_TOKEN),
        ..Default::default()
    })
    .await;
    let target = proxy.target("echo.test:{port}");
    let credential = base64::engine::general_purpose::STANDARD
        .encode(format!("{PROXY_USER}:{UNSENDABLE_TOKEN}"));

    let (status, response) = raw_request(
        &proxy,
        &format!(
            "GET http://{target}/x HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {credential}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;

    assert_eq!(status, 401, "{response}");
    assert_eq!(upstream.hits(), 0, "the upstream was reached");
}

#[tokio::test]
async fn a_client_that_half_closes_still_gets_the_destinations_reply() {
    const REQUEST: &[u8] = b"request";
    const REPLY: &[u8] = b"the reply";
    let listener = tokio::net::TcpListener::bind(LOOPBACK_ANY_PORT)
        .await
        .unwrap();
    let destination = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        socket.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, REQUEST);
        socket.write_all(REPLY).await.unwrap();
    });
    let proxy = start(Setup {
        allowed: vec!["echo.test:{port}"],
        upstream: Some(destination),
        ..Default::default()
    })
    .await;

    let (status, head, mut stream) = proxy.connect("echo.test:{port}", "").await;
    assert_eq!(status, 200, "{head}");
    stream.write_all(REQUEST).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    tokio::time::timeout(READ_DEADLINE, stream.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();

    assert_eq!(reply, REPLY);
    let e = proxy.tunnel_event().await;
    assert_eq!(e.detail["bytes_up"], REQUEST.len());
    assert_eq!(e.detail["bytes_down"], REPLY.len());
    assert_eq!(e.detail["end"], "closed");
}
