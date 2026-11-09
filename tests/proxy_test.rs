//! Forward-proxy mode: CONNECT tunnels to allowlisted hosts only, never to
//! private addresses or around a provider's metering, with the broker
//! token, a per-agent cap and one flight-recorder event per tunnel; and
//! absolute-form plain-HTTP requests handled as egress.

use qontain::network::broker::{AgentPolicy, Credential, EgressBroker};
use qontain::spec::Budget;
use qontain::state::events::{Event, EventKind, EventLog, Outcome};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const ECHO: &str = "echo.test";
const ANTHROPIC: &str = "api.anthropic.com";

/// A TCP upstream that echoes whatever it reads.
async fn echo() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

/// A plain-HTTP upstream answering every request with its path.
async fn http_upstream() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let app = axum::Router::new()
        .fallback(|uri: axum::http::Uri| async move { format!("you asked for {}", uri.path()) });
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    addr
}

#[derive(Default)]
struct Setup {
    allowed: Vec<String>,
    budget: Option<Budget>,
    credentials: Vec<Credential>,
    token: Option<&'static str>,
    idle: Option<Duration>,
}

struct Broker {
    addr: SocketAddr,
    upstream: SocketAddr,
    events: std::path::PathBuf,
    broker: EgressBroker,
    _dir: tempfile::TempDir,
}

async fn start(setup: Setup) -> Broker {
    let dir = tempfile::tempdir().unwrap();
    let events = dir.path().join("run.jsonl");
    let upstream = echo().await;
    let mut b = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    )
    .with_test_resolution(ECHO, upstream)
    .with_test_resolution(ANTHROPIC, upstream)
    .with_auth_token(setup.token.map(String::from));
    if let Some(idle) = setup.idle {
        b = b.with_tunnel_timeouts(idle, Duration::from_secs(30));
    }
    b.attach_event_log(Arc::new(
        EventLog::create_at("run", events.clone()).unwrap(),
    ))
    .await;
    let port = upstream.port();
    b.try_register(AgentPolicy {
        agent_name: "agent".into(),
        source_ips: vec!["127.0.0.1".into()],
        allowed_hosts: setup
            .allowed
            .iter()
            .map(|h| h.replace("{port}", &port.to_string()))
            .collect(),
        budget: setup.budget,
        credentials: setup.credentials,
        ..Default::default()
    })
    .await
    .unwrap();
    let (addr, bound) = b.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await.unwrap();
    tokio::spawn(bound.serve());
    Broker {
        addr,
        upstream,
        events,
        broker: b,
        _dir: dir,
    }
}

impl Broker {
    fn target(&self, host: &str) -> String {
        format!("{host}:{}", self.upstream.port())
    }

    fn events(&self) -> Vec<Event> {
        EventLog::read_at(&self.events).unwrap()
    }

    /// The tunnel event, once the tunnel has closed and recorded it.
    async fn tunnel_event(&self) -> Event {
        for _ in 0..200 {
            if let Some(e) = self
                .events()
                .into_iter()
                .find(|e| e.kind == EventKind::Tunnel)
            {
                return e;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no tunnel event in {:?}", self.events());
    }

    fn last_denial(&self) -> Event {
        let e = self.events().into_iter().last().expect("an event");
        assert_eq!(e.kind, EventKind::EgressDenied, "{e:?}");
        e
    }
}

/// Send a CONNECT on `stream`; returns the status and the response head.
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

async fn connect(b: &Broker, target: &str, extra: &str) -> (u16, String, tokio::net::TcpStream) {
    let mut stream = tokio::net::TcpStream::connect(b.addr).await.unwrap();
    let (status, head) = connect_on(&mut stream, target, extra).await;
    (status, head, stream)
}

/// The rest of a refused CONNECT's response.
async fn body_of(mut stream: tokio::net::TcpStream) -> String {
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

async fn ping<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, msg: &[u8]) {
    stream.write_all(msg).await.unwrap();
    let mut back = vec![0u8; msg.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut back))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back, msg);
}

fn budget(yaml: &str) -> Option<Budget> {
    let b: Budget = serde_yaml::from_str(yaml).unwrap();
    b.validate().unwrap();
    Some(b)
}

#[tokio::test]
async fn an_allowlisted_host_is_tunnelled_and_recorded() {
    let b = start(Setup {
        allowed: vec![format!("{ECHO}:{{port}}")],
        ..Default::default()
    })
    .await;
    let (status, head, mut stream) = connect(&b, &b.target(ECHO), "").await;
    assert_eq!(status, 200, "{head}");
    ping(&mut stream, b"hello through the broker").await;
    ping(&mut stream, b"again").await;
    stream.shutdown().await.unwrap();
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty());

    let e = b.tunnel_event().await;
    assert_eq!(e.agent, "agent");
    assert_eq!(e.outcome(), Some(Outcome::Ok));
    assert_eq!(e.detail["host"], ECHO);
    assert_eq!(e.detail["port"], b.upstream.port());
    assert_eq!(e.detail["resolved_ip"], "127.0.0.1");
    assert_eq!(e.detail["bytes_up"], 29);
    assert_eq!(e.detail["bytes_down"], 29);
    assert_eq!(e.detail["end"], "closed");
    assert!(e.detail["duration_ms"].is_u64());
    let metrics = b.broker.metrics().render_prometheus();
    assert!(metrics.contains("qontain_tunnels_total 1"), "{metrics}");
    assert!(
        metrics.contains("qontain_tunnel_bytes_total 58"),
        "{metrics}"
    );
}

#[tokio::test]
async fn unlisted_hosts_and_unlisted_ports_are_refused() {
    let b = start(Setup {
        allowed: vec![ECHO.into()],
        ..Default::default()
    })
    .await;
    let (status, _, stream) = connect(&b, "elsewhere.test:443", "").await;
    assert_eq!(status, 403);
    assert!(body_of(stream).await.contains("allowlist"));
    let denied = b.last_denial();
    assert_eq!(denied.detail["reason"], "not_in_allowlist");
    assert_eq!(denied.detail["method"], "CONNECT");
    assert_eq!(denied.outcome(), Some(Outcome::DeniedNotInAllowlist));

    // A bare entry allows port 443 only; the echo port needs host:port.
    let (status, _, stream) = connect(&b, &b.target(ECHO), "").await;
    assert_eq!(status, 403);
    assert!(body_of(stream).await.contains("only port 443"));
    assert_eq!(b.last_denial().detail["reason"], "port_not_allowed");

    let (status, _, _) = connect(&b, "no-port.test", "").await;
    assert_eq!(status, 400);
    assert_eq!(b.last_denial().detail["reason"], "invalid_host");
    assert!(
        b.events().iter().all(|e| e.kind != EventKind::Tunnel),
        "nothing was tunnelled"
    );
}

#[tokio::test]
async fn provider_hosts_are_not_tunnelled_around_a_budget_or_credential() {
    let listed = vec![format!("{ANTHROPIC}:{{port}}")];
    let b = start(Setup {
        allowed: listed.clone(),
        budget: budget("max_cost_usd: 5"),
        ..Default::default()
    })
    .await;
    let (status, _, stream) = connect(&b, &b.target(ANTHROPIC), "").await;
    assert_eq!(status, 403);
    let body = body_of(stream).await;
    assert!(body.contains("base URL"), "{body}");
    let denied = b.last_denial();
    assert_eq!(denied.detail["reason"], "provider_not_tunnelled");
    assert_eq!(denied.outcome(), Some(Outcome::DeniedBudget));

    let b = start(Setup {
        allowed: listed.clone(),
        credentials: vec![Credential::new(ANTHROPIC, "x-api-key", "sk-held").unwrap()],
        ..Default::default()
    })
    .await;
    let (status, _, _) = connect(&b, &b.target(ANTHROPIC), "").await;
    assert_eq!(status, 403);
    assert_eq!(b.last_denial().detail["reason"], "provider_not_tunnelled");

    // No spend limit and no held key: nothing for a tunnel to bypass.
    let b = start(Setup {
        allowed: listed,
        budget: budget("max_tool_calls: 3"),
        ..Default::default()
    })
    .await;
    let (status, head, mut stream) = connect(&b, &b.target(ANTHROPIC), "").await;
    assert_eq!(status, 200, "{head}");
    ping(&mut stream, b"ok").await;
}

#[tokio::test]
async fn names_resolving_to_private_addresses_are_refused() {
    let b = start(Setup {
        allowed: vec![
            "localhost:{port}".into(),
            "127.0.0.1:{port}".into(),
            "169.254.169.254".into(),
            "10.200.0.1".into(),
        ],
        ..Default::default()
    })
    .await;
    let port = b.upstream.port();
    for target in [
        format!("localhost:{port}"),
        format!("127.0.0.1:{port}"),
        "169.254.169.254:443".into(),
        "10.200.0.1:443".into(),
    ] {
        let (status, head, stream) = connect(&b, &target, "").await;
        assert_eq!(status, 403, "{target}: {head}");
        assert!(body_of(stream).await.contains("private"), "{target}");
        let denied = b.last_denial();
        assert_eq!(denied.detail["reason"], "private_address", "{target}");
        assert_eq!(denied.outcome(), Some(Outcome::DeniedInvalidHost));
    }
}

#[tokio::test]
async fn the_broker_token_is_required_when_set() {
    use base64::Engine;
    let b = start(Setup {
        allowed: vec![format!("{ECHO}:{{port}}")],
        token: Some("s3cret"),
        ..Default::default()
    })
    .await;
    let (status, head, _) = connect(&b, &b.target(ECHO), "").await;
    assert_eq!(status, 407);
    assert!(
        head.to_ascii_lowercase()
            .contains("proxy-authenticate: basic"),
        "{head}"
    );
    let wrong = base64::engine::general_purpose::STANDARD.encode("qontain:nope");
    let (status, _, _) = connect(
        &b,
        &b.target(ECHO),
        &format!("Proxy-Authorization: Basic {wrong}\r\n"),
    )
    .await;
    assert_eq!(status, 407);

    let right = base64::engine::general_purpose::STANDARD.encode("qontain:s3cret");
    let (status, head, mut stream) = connect(
        &b,
        &b.target(ECHO),
        &format!("Proxy-Authorization: Basic {right}\r\n"),
    )
    .await;
    assert_eq!(status, 200, "{head}");
    ping(&mut stream, b"authenticated").await;
    let (status, _, _) = connect(&b, &b.target(ECHO), "X-Qontain-Token: s3cret\r\n").await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn open_tunnels_are_capped_per_agent() {
    let b = start(Setup {
        allowed: vec![format!("{ECHO}:{{port}}")],
        budget: budget("max_tool_calls: 3\nmax_concurrent_requests: 1"),
        ..Default::default()
    })
    .await;
    let (status, _, mut first) = connect(&b, &b.target(ECHO), "").await;
    assert_eq!(status, 200);
    ping(&mut first, b"one").await;
    let (status, _, second) = connect(&b, &b.target(ECHO), "").await;
    assert_eq!(status, 429);
    assert!(body_of(second).await.contains("too many open tunnels"));
    assert_eq!(b.last_denial().detail["reason"], "concurrency_limit");

    drop(first);
    b.tunnel_event().await;
    let (status, _, mut third) = connect(&b, &b.target(ECHO), "").await;
    assert_eq!(status, 200, "the slot is free once the tunnel closed");
    ping(&mut third, b"three").await;
}

#[tokio::test]
async fn idle_tunnels_are_closed() {
    let b = start(Setup {
        allowed: vec![format!("{ECHO}:{{port}}")],
        idle: Some(Duration::from_millis(200)),
        ..Default::default()
    })
    .await;
    let (status, _, mut stream) = connect(&b, &b.target(ECHO), "").await;
    assert_eq!(status, 200);
    ping(&mut stream, b"x").await;
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest))
        .await
        .expect("the broker closes an idle tunnel")
        .unwrap();
    assert_eq!(b.tunnel_event().await.detail["end"], "idle_timeout");
}

#[tokio::test]
async fn tunnels_work_on_an_agent_unix_socket() {
    let b = start(Setup {
        allowed: vec![format!("{ECHO}:{{port}}")],
        ..Default::default()
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("agent.sock");
    let bound = b
        .broker
        .bind_unix(&sock, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    tokio::spawn(bound.serve());
    let mut stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
    let (status, head) = connect_on(&mut stream, &b.target(ECHO), "").await;
    assert_eq!(status, 200, "{head}");
    ping(&mut stream, b"over the socket").await;
    drop(stream);
    assert_eq!(b.tunnel_event().await.agent, "agent");
}

#[tokio::test]
async fn plain_http_proxy_requests_are_handled_as_egress() {
    let dir = tempfile::tempdir().unwrap();
    let events = dir.path().join("run.jsonl");
    let up = http_upstream().await;
    let b = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    )
    .with_test_resolution("mirror.test", up);
    b.attach_event_log(Arc::new(
        EventLog::create_at("run", events.clone()).unwrap(),
    ))
    .await;
    b.try_register(AgentPolicy {
        agent_name: "agent".into(),
        source_ips: vec!["127.0.0.1".into()],
        allowed_hosts: vec![format!("mirror.test:{}", up.port())],
        ..Default::default()
    })
    .await
    .unwrap();
    let (addr, bound) = b.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await.unwrap();
    tokio::spawn(bound.serve());

    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::http(format!("http://{addr}")).unwrap())
        .build()
        .unwrap();
    let r = client
        .get(format!("http://mirror.test:{}/simple/pkg/", up.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "you asked for /simple/pkg/");
    // A path matching a broker route is still the upstream's.
    let r = client
        .get(format!("http://mirror.test:{}/healthz", up.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(r.text().await.unwrap(), "you asked for /healthz");
    let r = client
        .get("http://elsewhere.test/healthz")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    let recorded = EventLog::read_at(&events).unwrap();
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

#[tokio::test]
async fn proxy_form_requests_to_the_broker_itself_are_served_by_the_broker() {
    // busybox wget honours HTTP_PROXY but not NO_PROXY, so it asks the
    // broker for the broker's own address in proxy form.
    let b = start(Setup::default()).await;
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::http(format!("http://{}", b.addr)).unwrap())
        .build()
        .unwrap();
    for host in [b.addr.to_string(), format!("localhost:{}", b.addr.port())] {
        let r = client
            .get(format!("http://{host}/healthz"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "{host}");
        let r = client
            .get(format!("http://{host}/egress/example.com/x"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            403,
            "{host}: an unlisted host, as without the proxy"
        );
        assert!(
            r.text().await.unwrap().contains("allowlist"),
            "{host}: refused by the allowlist, not as a private address"
        );
    }
}

#[tokio::test]
async fn proxy_form_posts_to_the_broker_reach_their_routes() {
    let b = start(Setup::default()).await;
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::http(format!("http://{}", b.addr)).unwrap())
        .build()
        .unwrap();
    let r = client
        .post(format!("http://{}/tools/lookup", b.addr))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_ne!(r.status(), 405, "{:?}", r.text().await);
}
