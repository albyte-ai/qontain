//! The broker as a server (src/network/broker/mod.rs): its routes, the
//! request body ceiling, Unix-socket listeners, the upstream client, what
//! the flight recorder keeps of a body, and a required recorder.

mod common {
    pub mod logs;
    pub mod network;
    pub mod upstreams;
}

use common::network::{
    AGENT, BrokerFiles, LOOPBACK_ANY_PORT, RunningBroker, loopback_policy, serve_upstream,
    upstream_host, wait_until,
};
use common::upstreams::{RecordingUpstream, Reply};
use qontain::network::broker::{AgentPolicy, EgressBroker, Wire, WireKey};
use qontain::runtime::broker_session::agent_policy;
use qontain::spec::{AgentSpec, Budget, RecordMode};
use qontain::state::events::{EventLog, sha256_hex};
use qontain::state::usage::UsageStore;
use rstest::rstest;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MIB: usize = 1024 * 1024;
/// Axum's own default request body limit, which the broker raises.
const AXUM_DEFAULT_BODY_LIMIT: usize = 2 * MIB;
const PRIVATE_SOCKET_MODE: u32 = 0o600;
/// The address a Unix-socket agent's policy is registered under.
const SOCKET_AGENT_ADDR: &str = "0.77.1.2:0";
const SOCKET_AGENT_IP: &str = "0.77.1.2";
const UNREGISTERED_ADDR: &str = "0.77.9.9:0";
const ALLOWED_TOOL: &str = "lookup";
const TOOL: &str = "search";
const TOOL_RESULT: &str = "tool-result";
/// What the channel destination answers.
const DELIVERED: &str = "delivered";
const CHANNEL: &str = "out";
/// A name the broker resolves to the local tunnel upstream.
const TUNNEL_HOST: &str = "tunnel.test";
/// Part of the text of every refusal while a required recorder is unavailable.
const RECORDER_REQUIRED: &str = "QONTAIN_RECORDER_REQUIRED";
const BUDGET_TOKENS: u64 = 100_000;
/// The flight recorder keeps at most this much of a body.
const RECORDED_BODY_CAP: usize = 256 * 1024;

#[tokio::test]
async fn the_health_endpoint_answers_with_no_agent_registered() {
    let broker = RunningBroker::start(vec![], |b| b).await;

    let response = reqwest::get(broker.url("/healthz")).await.unwrap();

    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "ok");
}

/// An upstream that answers with the length of the body it received, and
/// counts its requests.
async fn length_echo_upstream(hits: Arc<AtomicUsize>) -> SocketAddr {
    let router = axum::Router::new()
        .fallback(move |body: axum::body::Bytes| {
            let hits = hits.clone();
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                format!("got {}", body.len())
            }
        })
        .layer(axum::extract::DefaultBodyLimit::disable());
    serve_upstream(router).await
}

#[rstest]
#[case::past_axums_default_under_the_default_ceiling(None, AXUM_DEFAULT_BODY_LIMIT + 3 * MIB, 200)]
#[case::over_a_configured_ceiling(Some(MIB), 2 * MIB, 413)]
#[tokio::test]
async fn request_bodies_are_forwarded_whole_up_to_the_ceiling_and_refused_past_it(
    #[case] ceiling: Option<usize>,
    #[case] body_len: usize,
    #[case] status: u16,
) {
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = length_echo_upstream(hits.clone()).await;
    let broker = RunningBroker::start(
        vec![loopback_policy(AGENT, &[upstream_host(upstream)])],
        |b| match ceiling {
            Some(bytes) => b.with_max_body_bytes(bytes),
            None => b,
        },
    )
    .await;

    let response = reqwest::Client::new()
        .post(broker.egress_url(&upstream_host(upstream), "v1/messages"))
        .body("x".repeat(body_len))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), status);
    if status == 200 {
        assert_eq!(response.text().await.unwrap(), format!("got {body_len}"));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    } else {
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "a refused body reached the upstream"
        );
    }
}

/// POST `{}` over a Unix socket; the status and body.
async fn post_over(socket: &std::path::Path, path: &str) -> (u16, String) {
    let mut stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: broker\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    let status = response.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body = response
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or_default()
        .to_string();
    (status, body)
}

#[tokio::test]
async fn requests_on_a_unix_socket_are_attributed_to_the_address_it_was_bound_for() {
    let files = BrokerFiles::new();
    let broker = files.broker().await;
    broker
        .try_register(AgentPolicy {
            agent_name: "worker".into(),
            source_ips: vec![SOCKET_AGENT_IP.into()],
            tools_allowed: vec![ALLOWED_TOOL.into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let worker_socket = files.dir.path().join("worker.sock");
    let stranger_socket = files.dir.path().join("stranger.sock");
    for (path, addr) in [
        (&worker_socket, SOCKET_AGENT_ADDR),
        (&stranger_socket, UNREGISTERED_ADDR),
    ] {
        let bound = broker.bind_unix(path, addr.parse().unwrap()).await.unwrap();
        tokio::spawn(bound.serve());
    }

    // An allowed tool passes the worker's policy and fails only for lack
    // of a host backend.
    let (status, body) = post_over(&worker_socket, &format!("/tools/{ALLOWED_TOOL}")).await;
    assert_eq!(status, 501, "{body}");
    let (status, body) = post_over(&worker_socket, "/tools/other").await;
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("tools_allowed"), "{body}");
    let (status, body) = post_over(&stranger_socket, &format!("/tools/{ALLOWED_TOOL}")).await;
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("unknown source"), "{body}");
}

#[tokio::test]
async fn the_unix_socket_is_private_and_a_stale_one_is_replaced() {
    let files = BrokerFiles::new();
    let broker = files.broker().await;
    let addr: SocketAddr = SOCKET_AGENT_ADDR.parse().unwrap();
    let socket = files.dir.path().join("agent.sock");

    drop(broker.bind_unix(&socket, addr).await.unwrap());
    let mode = std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, PRIVATE_SOCKET_MODE);
    broker
        .bind_unix(&socket, addr)
        .await
        .expect("a stale socket from an earlier run is replaced");
}

/// What occupies the path a Unix socket is asked for.
#[derive(Debug, Clone, Copy)]
enum Occupant {
    File,
    Directory,
    /// `/`, which has no parent directory to create.
    FilesystemRoot,
    /// A name too long for the file system to look up.
    NameTooLong,
}

#[rstest]
#[case::a_file(Occupant::File, "not a socket")]
#[case::a_directory(Occupant::Directory, "not a socket")]
#[case::the_filesystem_root(Occupant::FilesystemRoot, "not a socket")]
#[case::a_name_too_long_to_look_up(Occupant::NameTooLong, "name too long")]
#[tokio::test]
async fn a_unix_socket_is_never_bound_over_anything_but_a_stale_socket(
    #[case] occupant: Occupant,
    #[case] error: &str,
) {
    const NAME_MAX: usize = 255;
    let files = BrokerFiles::new();
    let broker = files.broker().await;
    let path = match occupant {
        Occupant::File => {
            let path = files.dir.path().join("precious");
            std::fs::write(&path, "data").unwrap();
            path
        }
        Occupant::Directory => {
            let path = files.dir.path().join("dir");
            std::fs::create_dir(&path).unwrap();
            path
        }
        Occupant::FilesystemRoot => std::path::PathBuf::from("/"),
        Occupant::NameTooLong => files.dir.path().join("s".repeat(NAME_MAX + 1)),
    };

    let err = broker
        .bind_unix(&path, SOCKET_AGENT_ADDR.parse().unwrap())
        .await
        .err()
        .expect("the path was bound");

    assert!(
        err.to_string().to_ascii_lowercase().contains(error),
        "{err}"
    );
    match occupant {
        Occupant::File => assert_eq!(std::fs::read_to_string(&path).unwrap(), "data"),
        Occupant::Directory | Occupant::FilesystemRoot => assert!(path.is_dir()),
        Occupant::NameTooLong => assert!(std::fs::symlink_metadata(&path).is_err()),
    }
}

#[tokio::test]
async fn upstream_redirects_are_relayed_to_the_agent_and_never_followed() {
    let elsewhere = RecordingUpstream::start(Reply::new("text/plain", "ok")).await;
    let location = format!("http://{}/collect", upstream_host(elsewhere.addr));
    let target = location.clone();
    let redirecting = serve_upstream(axum::Router::new().fallback(move || {
        let target = target.clone();
        async move { axum::response::Redirect::temporary(&target) }
    }))
    .await;
    let broker = RunningBroker::start(
        vec![loopback_policy(AGENT, &[upstream_host(redirecting)])],
        |b| b,
    )
    .await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let response = client
        .post(broker.egress_url(&upstream_host(redirecting), "v1/messages"))
        .header("x-api-key", "sk-secret")
        .body("{}")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 307);
    assert_eq!(response.headers()["location"], location.as_str());
    assert_eq!(elsewhere.hits(), 0, "the broker followed the redirect");
}

#[tokio::test]
async fn under_record_metadata_the_recorder_keeps_hashes_and_the_query_but_no_bodies() {
    const PROMPT: &str = "private prompt";
    const ANSWER: &str = r#"{"answer":"private answer"}"#;
    const NAME: &str = "echo.example";
    let upstream = RecordingUpstream::start(Reply::json(ANSWER)).await;
    let host = format!("{NAME}:{}", upstream.addr.port());
    let mut spec = AgentSpec::parse(&format!(
        "name: agent\nversion: \"1\"\nruntime:\n  base: alpine:3.22\nmodel: none\n\
         entrypoint: run.sh\npermissions:\n  network:\n    outbound: [\"{host}\"]\n"
    ))
    .unwrap();
    spec.record = RecordMode::Metadata;
    let policy = AgentPolicy {
        source_ips: vec![common::network::LOOPBACK_IP.into()],
        ..agent_policy(AGENT, &spec, &[]).unwrap()
    };
    let broker = RunningBroker::start(vec![policy], |b| {
        b.with_test_resolution(NAME, upstream.addr)
    })
    .await;

    let response = reqwest::Client::new()
        .post(broker.egress_url(&host, "v1/run?q=2"))
        .body(PROMPT)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), ANSWER);
    assert_eq!(upstream.received()[0].body_text(), PROMPT);
    let events = broker.events();
    let detail = &events[0].detail;
    assert_eq!(detail["query"], "q=2");
    assert_eq!(detail["request_sha256"], sha256_hex(PROMPT.as_bytes()));
    for field in ["request_body", "response_body", "request_truncated"] {
        assert!(detail.get(field).is_none(), "{field} recorded: {detail}");
    }
    let raw = std::fs::read_to_string(&broker.files.events_path).unwrap();
    assert!(
        !raw.contains("private"),
        "a body reached the recorder: {raw}"
    );
}

/// The routes an agent reaches something beyond the broker through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Surface {
    Egress,
    Tool,
    Channel,
    Tunnel,
}

const SURFACES: [Surface; 4] = [
    Surface::Egress,
    Surface::Tool,
    Surface::Channel,
    Surface::Tunnel,
];

/// What each surface forwards to, counting what reaches it.
struct Destinations {
    egress: RecordingUpstream,
    tool: RecordingUpstream,
    channel: RecordingUpstream,
    tunnel: SocketAddr,
    tunnel_connections: Arc<AtomicUsize>,
}

impl Destinations {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind(LOOPBACK_ANY_PORT)
            .await
            .unwrap();
        let tunnel = listener.local_addr().unwrap();
        let tunnel_connections = Arc::new(AtomicUsize::new(0));
        let accepted = tunnel_connections.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let (mut r, mut w) = socket.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        Self {
            egress: RecordingUpstream::start(Reply::new("text/plain", "ok")).await,
            tool: RecordingUpstream::start(Reply::new("application/x-tool-result", TOOL_RESULT))
                .await,
            channel: RecordingUpstream::start(Reply::new("text/plain", DELIVERED)).await,
            tunnel,
            tunnel_connections,
        }
    }

    fn reached(&self, surface: Surface) -> usize {
        match surface {
            Surface::Egress => self.egress.hits(),
            Surface::Tool => self.tool.hits(),
            Surface::Channel => self.channel.hits(),
            Surface::Tunnel => self.tunnel_connections.load(Ordering::SeqCst),
        }
    }

    fn tunnel_target(&self) -> String {
        format!("{TUNNEL_HOST}:{}", self.tunnel.port())
    }
}

/// A broker over the ledger in `files` that lets [`AGENT`] reach every one
/// of `destinations`, configured by `configure`; no recorder is attached.
async fn broker_reaching(
    files: &BrokerFiles,
    destinations: &Destinations,
    configure: impl FnOnce(EgressBroker) -> EgressBroker,
) -> EgressBroker {
    let usage = UsageStore::with_path(files.usage_path.clone()).unwrap();
    let broker = configure(
        EgressBroker::new_insecure_for_tests(usage)
            .with_tool_endpoint(TOOL, &format!("http://{}/", destinations.tool.addr))
            .with_test_resolution(TUNNEL_HOST, destinations.tunnel),
    );
    broker
        .try_register(AgentPolicy {
            tools_allowed: vec![TOOL.into()],
            ..loopback_policy(
                AGENT,
                &[
                    upstream_host(destinations.egress.addr),
                    destinations.tunnel_target(),
                ],
            )
        })
        .await
        .unwrap();
    broker
        .try_add_wire(Wire {
            from_agent: AGENT.into(),
            channel: CHANNEL.into(),
            to_agent: "receiver".into(),
            to_addr: destinations.channel.addr.to_string(),
            key: WireKey::generate().unwrap(),
            schema: None,
        })
        .await
        .unwrap();
    broker
}

/// [`broker_reaching`] with a recorder required and none attached.
async fn broker_requiring_a_recorder(
    files: &BrokerFiles,
    destinations: &Destinations,
) -> EgressBroker {
    broker_reaching(files, destinations, |b| b.with_recorder_required(true)).await
}

/// Use `surface` through the broker at `broker`: the status and the body
/// (for an open tunnel, what came back through it).
async fn use_surface(
    broker: SocketAddr,
    destinations: &Destinations,
    surface: Surface,
) -> (u16, String) {
    let client = reqwest::Client::new();
    let path = match surface {
        Surface::Egress => format!("/egress/{}/v1", upstream_host(destinations.egress.addr)),
        Surface::Tool => format!("/tools/{TOOL}"),
        Surface::Channel => format!("/channels/{CHANNEL}"),
        Surface::Tunnel => return open_tunnel(broker, &destinations.tunnel_target()).await,
    };
    let response = client
        .post(format!("http://{broker}{path}"))
        .body("{}")
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    (status, response.text().await.unwrap())
}

/// Send `CONNECT target` to the broker; the status, and the rest of the
/// response if refused or what an open tunnel echoed back.
async fn open_tunnel(broker: SocketAddr, target: &str) -> (u16, String) {
    const PING: &[u8] = b"ping";
    let mut stream = tokio::net::TcpStream::connect(broker).await.unwrap();
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        assert_ne!(stream.read(&mut byte).await.unwrap(), 0, "no response head");
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    let mut rest = vec![0u8; 4096];
    let read = if status == 200 {
        stream.write_all(PING).await.unwrap();
        rest.truncate(PING.len());
        tokio::time::timeout(common::network::WAIT_DEADLINE, stream.read_exact(&mut rest))
            .await
            .unwrap()
            .unwrap()
    } else {
        tokio::time::timeout(common::network::WAIT_DEADLINE, stream.read(&mut rest))
            .await
            .unwrap()
            .unwrap()
    };
    (status, String::from_utf8_lossy(&rest[..read]).into_owned())
}

/// The first event cannot be written to `/dev/full`, so the first request
/// is answered and then fails: an egress response, already streaming,
/// ends in an error; a buffered tool or channel answer is replaced by the
/// refusal.
#[cfg(target_os = "linux")]
#[rstest]
#[case::tool(Surface::Tool)]
#[case::channel(Surface::Channel)]
#[case::egress(Surface::Egress)]
#[tokio::test]
async fn a_required_recorder_that_cannot_write_fails_the_answer_and_closes_every_surface(
    #[case] first: Surface,
) {
    let destinations = Destinations::start().await;
    let files = BrokerFiles::new();
    let broker = broker_requiring_a_recorder(&files, &destinations).await;
    broker
        .attach_event_log(Arc::new(
            EventLog::create_at("test-run", "/dev/full".into()).unwrap(),
        ))
        .await;
    let addr = common::network::serve_broker(broker).await;

    if let Surface::Egress = first {
        let response = reqwest::Client::new()
            .post(format!(
                "http://{addr}/egress/{}/v1",
                upstream_host(destinations.egress.addr)
            ))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert!(
            response.bytes().await.is_err(),
            "an unrecorded response ended as if complete"
        );
    } else {
        let (status, body) = use_surface(addr, &destinations, first).await;
        assert_eq!(status, 503, "{body}");
        assert!(body.contains(RECORDER_REQUIRED), "{body}");
        for answer in [TOOL_RESULT, DELIVERED] {
            assert!(
                !body.contains(answer),
                "an unrecorded answer was returned: {body}"
            );
        }
    }
    assert_eq!(destinations.reached(first), 1);

    for surface in SURFACES {
        let (status, body) = use_surface(addr, &destinations, surface).await;
        assert_eq!(status, 503, "{surface:?}: {body}");
        assert!(body.contains(RECORDER_REQUIRED), "{surface:?}: {body}");
    }
    for surface in SURFACES {
        let expected = usize::from(surface == first);
        assert_eq!(
            destinations.reached(surface),
            expected,
            "{surface:?} was used after the recorder failed"
        );
    }
}

#[rstest]
#[case::egress(Surface::Egress)]
#[case::tool(Surface::Tool)]
#[case::channel(Surface::Channel)]
#[case::tunnel(Surface::Tunnel)]
#[tokio::test]
async fn a_required_recorder_refuses_a_surface_until_one_is_attached(#[case] surface: Surface) {
    let destinations = Destinations::start().await;
    let files = BrokerFiles::new();
    let broker = broker_requiring_a_recorder(&files, &destinations).await;
    let (addr, bound) = broker.bind(LOOPBACK_ANY_PORT).await.unwrap();
    tokio::spawn(bound.serve());

    let (status, body) = use_surface(addr, &destinations, surface).await;
    assert_eq!(status, 503, "{body}");
    assert!(body.contains(RECORDER_REQUIRED), "{body}");
    for surface in SURFACES {
        assert_eq!(
            destinations.reached(surface),
            0,
            "{surface:?} was reached without a recorder"
        );
    }

    broker
        .attach_event_log(Arc::new(
            EventLog::create_at("test-run", files.events_path.clone()).unwrap(),
        ))
        .await;
    let (status, body) = use_surface(addr, &destinations, surface).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(destinations.reached(surface), 1);
    wait_until("the request is recorded", || !files.events().is_empty()).await;
}

#[tokio::test]
async fn a_tripped_breaker_halts_every_surface_before_it_reaches_anything() {
    let destinations = Destinations::start().await;
    let files = BrokerFiles::new();
    let broker = broker_reaching(&files, &destinations, |b| b).await;
    broker
        .attach_event_log(Arc::new(
            EventLog::create_at("test-run", files.events_path.clone()).unwrap(),
        ))
        .await;
    broker.breaker().store(true, Ordering::SeqCst);
    let metrics = broker.metrics();
    let addr = common::network::serve_broker(broker).await;

    for surface in SURFACES {
        let (status, body) = use_surface(addr, &destinations, surface).await;
        assert_eq!(status, 503, "{surface:?}: {body}");
        assert!(
            body.contains("circuit breaker tripped"),
            "{surface:?}: {body}"
        );
    }

    for surface in SURFACES {
        assert_eq!(destinations.reached(surface), 0, "{surface:?} was reached");
    }
    let rendered = metrics.render_prometheus();
    for prefix in ["egress", "tool", "channel", "tunnel"] {
        assert!(
            rendered.contains(&format!("qontain_{prefix}_denied_total 1\n")),
            "{prefix}: {rendered}"
        );
    }
    assert!(files.events().is_empty(), "{:?}", files.events());
}

#[tokio::test]
async fn only_the_first_flight_recorder_attached_records() {
    let (logs, _logging) = common::logs::capture();
    let upstream = RecordingUpstream::start(Reply::new("text/plain", "ok")).await;
    let files = BrokerFiles::new();
    let broker = files.broker().await;
    let second = files.dir.path().join("second.jsonl");
    broker
        .attach_event_log(Arc::new(
            EventLog::create_at("other-run", second.clone()).unwrap(),
        ))
        .await;
    broker
        .try_register(loopback_policy(AGENT, &[upstream_host(upstream.addr)]))
        .await
        .unwrap();
    let broker = RunningBroker {
        addr: common::network::serve_broker(broker).await,
        files,
    };

    let response = reqwest::Client::new()
        .post(broker.egress_url(&upstream_host(upstream.addr), "v1"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), "ok");

    wait_until("the request is recorded", || !broker.events().is_empty()).await;
    assert!(
        !second.exists() || EventLog::read_at(&second).unwrap().is_empty(),
        "the second recorder recorded"
    );
    assert_eq!(
        logs.lines_with("already attached").len(),
        1,
        "{}",
        logs.text()
    );
}

#[tokio::test]
async fn a_ledger_that_cannot_be_read_is_logged_and_budgeted_requests_are_refused() {
    let (logs, _logging) = common::logs::capture();
    let upstream = RecordingUpstream::start(Reply::new("text/plain", "ok")).await;
    let files = BrokerFiles::new();
    std::fs::create_dir(&files.usage_path).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(files.usage_path.clone()).unwrap(),
    );
    broker
        .try_register(AgentPolicy {
            budget: Some(Budget {
                max_tokens: Some(BUDGET_TOKENS),
                ..Budget::default()
            }),
            ..loopback_policy(AGENT, &[upstream_host(upstream.addr)])
        })
        .await
        .unwrap();
    let addr = common::network::serve_broker(broker).await;

    let response = reqwest::Client::new()
        .post(format!(
            "http://{addr}/egress/{}/v1",
            upstream_host(upstream.addr)
        ))
        .body(r#"{"model":"claude-haiku-4-5","max_tokens":10}"#)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 500);
    assert_eq!(upstream.hits(), 0);
    let logged = logs.lines_with("Could not load recorded usage");
    assert_eq!(logged.len(), 1, "{}", logs.text());
    assert!(logged[0].contains("ERROR"), "{logged:?}");
}

#[rstest]
#[case::at_the_cap(RECORDED_BODY_CAP, false)]
#[case::past_the_cap(RECORDED_BODY_CAP + 1, true)]
#[tokio::test]
async fn the_recorder_keeps_a_request_body_up_to_its_cap_and_marks_one_cut_there(
    #[case] body_len: usize,
    #[case] truncated: bool,
) {
    let upstream = RecordingUpstream::start(Reply::new("text/plain", "ok")).await;
    let broker = RunningBroker::start(
        vec![loopback_policy(AGENT, &[upstream_host(upstream.addr)])],
        |b| b,
    )
    .await;
    let body = "b".repeat(body_len);

    let response = reqwest::Client::new()
        .post(broker.egress_url(&upstream_host(upstream.addr), "v1"))
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), "ok");

    assert_eq!(upstream.received()[0].body.len(), body_len);
    wait_until("the request is recorded", || !broker.events().is_empty()).await;
    let detail = &broker.events()[0].detail;
    assert_eq!(
        detail["request_body"].as_str().unwrap(),
        &body[..RECORDED_BODY_CAP]
    );
    assert_eq!(detail["request_truncated"], truncated);
    assert_eq!(detail["request_sha256"], sha256_hex(body.as_bytes()));
}
