use super::*;
use crate::network::broker::EgressBroker;
use crate::state::usage::UsageStore;
use axum::body::{Body, Bytes};
use axum::http::Response;
use rstest::rstest;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Mutex;

/// One request the test server received.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    headers: HeaderMap,
    body: Value,
}

type Reply = Arc<dyn Fn(&Value) -> Response<Body> + Send + Sync>;

/// A loopback server answering each request with `reply`.
struct TestServer {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl TestServer {
    async fn start(reply: impl Fn(&Value) -> Response<Body> + Send + Sync + 'static) -> Self {
        let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
        let log = seen.clone();
        let reply: Reply = Arc::new(reply);
        let router =
            axum::Router::new().fallback(move |method: Method, headers: HeaderMap, body: Bytes| {
                let log = log.clone();
                let reply = reply.clone();
                async move {
                    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let response = reply(&body);
                    log.lock().unwrap().push(Seen {
                        method: method.to_string(),
                        headers,
                        body,
                    });
                    response
                }
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await });
        Self { addr, seen }
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    fn url(&self, host: &str) -> String {
        format!("http://{host}:{}/mcp", self.addr.port())
    }
}

fn json_reply(status: StatusCode, body: Value) -> Response<Body> {
    let mut response = Response::new(Body::from(body.to_string()));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

fn stream_reply(text: String) -> Response<Body> {
    let mut response = Response::new(Body::from(text));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    response
}

fn answer(request: &Value, result: Value) -> Value {
    json!({"jsonrpc":"2.0","id":request["id"],"result":result})
}

/// Pages of one tool each, `pages` of them, linked by cursors.
fn paged(pages: usize) -> impl Fn(&Value) -> Response<Body> {
    move |request| {
        let page: usize = request["params"]["cursor"]
            .as_str()
            .map_or(0, |c| c.parse().unwrap());
        let mut result = json!({"tools":[{"name": format!("tool{page}")}]});
        if page + 1 < pages {
            result["nextCursor"] = (page + 1).to_string().into();
        }
        json_reply(StatusCode::OK, answer(request, result))
    }
}

struct Broker {
    _dir: tempfile::TempDir,
    state: Arc<BrokerState>,
}

fn broker(tls: bool) -> Broker {
    let dir = tempfile::tempdir().unwrap();
    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = if tls {
        EgressBroker::new(usage)
    } else {
        EgressBroker::new_insecure_for_tests(usage)
    };
    Broker {
        state: broker.state.clone(),
        _dir: dir,
    }
}

fn modern() -> Negotiated {
    Negotiated {
        version: protocol::MODERN_VERSION.into(),
        era: Era::Modern,
    }
}

fn legacy() -> Negotiated {
    Negotiated {
        version: "2025-11-25".into(),
        era: Era::Legacy,
    }
}

fn upstream(broker: &Broker, server: McpServer, negotiated: Negotiated) -> Upstream {
    Upstream {
        state: broker.state.clone(),
        server,
        negotiated,
        session: None,
    }
}

fn server_at(url: &str, private: bool) -> McpServer {
    McpServer::new("issues", url, private, &["tool0"]).unwrap()
}

#[tokio::test]
async fn every_page_of_the_tool_list_is_read_with_the_agents_version() {
    let server = TestServer::start(paged(3)).await;
    let broker = broker(false);
    let upstream = upstream(&broker, server_at(&server.url("127.0.0.1"), true), modern());

    let pages = upstream.fetch_tools().await.unwrap();

    let names: Vec<&Value> = pages.iter().map(|p| &p["tools"][0]["name"]).collect();
    assert_eq!(names, ["tool0", "tool1", "tool2"]);
    let seen = server.seen();
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[0].body["method"], "tools/list");
    assert_eq!(seen[0].body["params"].get("cursor"), None);
    assert_eq!(seen[2].body["params"]["cursor"], "2");
    assert_eq!(
        seen[0].body["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"],
        protocol::MODERN_VERSION
    );
    assert_eq!(seen[0].headers["mcp-method"], "tools/list");
}

#[tokio::test]
async fn a_legacy_tool_list_is_read_in_the_agents_session_without_metadata() {
    let server = TestServer::start(paged(1)).await;
    let broker = broker(false);
    let mut upstream = upstream(&broker, server_at(&server.url("127.0.0.1"), true), legacy());
    upstream.session = Some("up-7".into());

    upstream.fetch_tools().await.unwrap();

    let seen = server.seen();
    assert_eq!(seen[0].headers["mcp-session-id"], "up-7");
    assert_eq!(seen[0].headers["mcp-protocol-version"], "2025-11-25");
    assert_eq!(seen[0].body["params"], json!({}));
}

#[tokio::test]
async fn a_tool_list_streamed_as_events_is_read_from_its_response_event() {
    let server = TestServer::start(|request| {
        let other = json!({"jsonrpc":"2.0","id":"someone-else","result":{"tools":[]}});
        let mine = answer(request, json!({"tools":[{"name":"tool0"}]}));
        stream_reply(format!(
            ": hi\n\ndata: not json\n\ndata: {other}\n\nid: 1\n\ndata: {mine}\n\n"
        ))
    })
    .await;
    let broker = broker(false);
    let upstream = upstream(&broker, server_at(&server.url("127.0.0.1"), true), modern());

    let pages = upstream.fetch_tools().await.unwrap();

    assert_eq!(pages, [json!({"tools":[{"name":"tool0"}]})]);
}

#[tokio::test]
async fn a_server_that_never_stops_paging_is_given_up_on() {
    let server = TestServer::start(paged(usize::MAX)).await;
    let broker = broker(false);
    let upstream = upstream(&broker, server_at(&server.url("127.0.0.1"), true), modern());

    let err = upstream.fetch_tools().await.unwrap_err();

    assert_eq!(
        err,
        FetchError::Failed("the tool list has more than 32 pages".into())
    );
    assert_eq!(server.seen().len(), MAX_FETCHED_PAGES);
}

#[rstest]
#[case::unauthorized(StatusCode::UNAUTHORIZED, json!({}), FetchError::Unauthorized)]
#[case::forbidden(StatusCode::FORBIDDEN, json!({}), FetchError::Unauthorized)]
#[case::server_error(
    StatusCode::INTERNAL_SERVER_ERROR,
    json!({}),
    FetchError::Failed("the server answered 500 Internal Server Error".into())
)]
#[case::another_id(
    StatusCode::OK,
    json!({"jsonrpc":"2.0","id":"x","result":{}}),
    FetchError::Failed("the server did not answer with a tool list".into())
)]
#[case::an_error(
    StatusCode::OK,
    json!({"jsonrpc":"2.0","id":"qontain-tools-list-0","error":{"code":1}}),
    FetchError::Failed("the server did not answer with a tool list".into())
)]
#[tokio::test]
async fn a_tool_list_the_server_does_not_give_is_a_fetch_error(
    #[case] status: StatusCode,
    #[case] body: Value,
    #[case] expected: FetchError,
) {
    let server = TestServer::start(move |_| json_reply(status, body.clone())).await;
    let broker = broker(false);
    let upstream = upstream(&broker, server_at(&server.url("127.0.0.1"), true), modern());

    assert_eq!(upstream.fetch_tools().await.unwrap_err(), expected);
}

#[tokio::test]
async fn a_tool_list_larger_than_the_body_limit_is_a_fetch_error() {
    let server = TestServer::start(|request| {
        json_reply(
            StatusCode::OK,
            answer(request, json!({"tools":[], "pad": "x".repeat(4096)})),
        )
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let small = EgressBroker::new_insecure_for_tests(usage).with_max_body_bytes(1024);
    let upstream = Upstream {
        state: small.state.clone(),
        server: server_at(&server.url("127.0.0.1"), true),
        negotiated: modern(),
        session: None,
    };

    let err = upstream.fetch_tools().await.unwrap_err();

    assert!(
        matches!(err, FetchError::Failed(ref why) if why.contains("size limit")),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_server_that_cannot_be_reached_is_a_fetch_error_without_its_url() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let broker = broker(false);
    let upstream = upstream(
        &broker,
        server_at(&format!("http://127.0.0.1:{port}/mcp?key=secret"), true),
        modern(),
    );

    let FetchError::Failed(why) = upstream.fetch_tools().await.unwrap_err() else {
        panic!("not a failure");
    };

    assert!(!why.contains("secret"), "{why}");
}

#[tokio::test]
async fn a_server_request_is_answered_method_not_found() {
    let server = TestServer::start(|_| json_reply(StatusCode::ACCEPTED, json!({}))).await;
    let broker = broker(false);
    let mut upstream = upstream(&broker, server_at(&server.url("127.0.0.1"), true), legacy());
    upstream.session = Some("up-1".into());

    let taken = upstream
        .refuse_server_request(&json!("srv-1"), "sampling/createMessage")
        .await;

    assert!(taken);

    let seen = server.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].body["id"], "srv-1");
    assert_eq!(seen[0].body["error"]["code"], -32601);
    assert!(
        seen[0].body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("sampling/createMessage")
    );
    assert_eq!(seen[0].headers["mcp-session-id"], "up-1");
}

#[tokio::test]
async fn a_legacy_server_is_told_of_a_cancelled_request_and_a_modern_one_is_not() {
    crate::runtime::testing::trace_everything();
    let server = TestServer::start(|_| json_reply(StatusCode::BAD_REQUEST, json!({}))).await;
    let broker = broker(false);
    let url = server.url("127.0.0.1");

    let modern_told = upstream(&broker, server_at(&url, true), modern())
        .cancel(&json!(4))
        .await;
    let legacy_took = upstream(&broker, server_at(&url, true), legacy())
        .cancel(&json!(4))
        .await;

    assert!(!modern_told);
    assert!(!legacy_took, "the server answered 400");

    let seen = server.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].body["method"], "notifications/cancelled");
    assert_eq!(seen[0].body["params"]["requestId"], 4);
}

#[tokio::test]
async fn a_message_to_a_server_that_is_gone_is_dropped() {
    crate::runtime::testing::trace_everything();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let broker = broker(false);
    let upstream = upstream(
        &broker,
        server_at(&format!("http://127.0.0.1:{port}/mcp"), true),
        legacy(),
    );

    assert!(!upstream.cancel(&json!(1)).await);
}

#[tokio::test]
async fn a_session_is_ended_with_delete_in_it() {
    let server = TestServer::start(|_| json_reply(StatusCode::OK, json!({}))).await;
    let broker = broker(false);
    let mut upstream = upstream(&broker, server_at(&server.url("127.0.0.1"), true), legacy());
    upstream.session = Some("up-9".into());

    let response = upstream.delete().await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let seen = server.seen();
    assert_eq!(seen[0].method, "DELETE");
    assert_eq!(seen[0].headers["mcp-session-id"], "up-9");
    assert_eq!(seen[0].headers["mcp-protocol-version"], "2025-11-25");
}

#[tokio::test]
async fn a_delete_without_a_usable_session_or_version_sends_neither() {
    let server = TestServer::start(|_| json_reply(StatusCode::OK, json!({}))).await;
    let broker = broker(false);
    let mut negotiated = legacy();
    negotiated.version = "bad\nversion".into();
    let mut upstream = upstream(
        &broker,
        server_at(&server.url("127.0.0.1"), true),
        negotiated,
    );
    upstream.session = Some("bad\nid".into());

    upstream.delete().await.unwrap();

    let seen = server.seen();
    assert!(!seen[0].headers.contains_key("mcp-session-id"));
    assert!(!seen[0].headers.contains_key("mcp-protocol-version"));
}

#[tokio::test]
async fn the_broker_held_credential_is_set_on_every_request() {
    let server = TestServer::start(paged(1)).await;
    let broker = broker(false);
    let credential =
        super::super::super::Credential::new("127.0.0.1", "authorization", "Bearer held").unwrap();
    let held = server_at(&server.url("127.0.0.1"), true).with_credential(credential);

    upstream(&broker, held, modern())
        .fetch_tools()
        .await
        .unwrap();

    assert_eq!(server.seen()[0].headers["authorization"], "Bearer held");
}

#[rstest]
#[case::loopback_literal("127.0.0.1", false, true)]
#[case::link_local_even_when_private("169.254.169.254", true, true)]
#[case::loopback_name("localhost", false, true)]
#[case::private_loopback_literal("127.0.0.1", true, false)]
#[case::private_loopback_name("localhost", true, false)]
#[tokio::test]
async fn a_real_broker_reaches_a_private_address_only_for_a_private_server(
    #[case] host: &str,
    #[case] private: bool,
    #[case] refused: bool,
) {
    let server = TestServer::start(paged(1)).await;
    let broker = broker(true);
    let scheme = if private { "http" } else { "https" };
    let url = format!("{scheme}://{host}:{}/mcp", server.addr.port());
    let upstream = upstream(&broker, server_at(&url, private), modern());
    let request = jsonrpc::request("1", "ping", serde_json::Map::new());

    let sent = upstream.post(&request, Vec::new()).await;

    assert_eq!(
        matches!(sent, Err(SendError::PrivateAddress)),
        refused,
        "{sent:?}"
    );
    assert_eq!(server.seen().is_empty(), refused);
}

#[test]
fn a_send_error_says_why_without_the_url() {
    assert_eq!(
        SendError::PrivateAddress.to_string(),
        "the server resolves only to private, loopback or link-local addresses"
    );
    assert_eq!(SendError::Failed("refused".into()).to_string(), "refused");
}

#[tokio::test]
async fn a_sigv4_credential_signs_the_request_instead_of_setting_a_header() {
    let server = TestServer::start(paged(1)).await;
    let broker = broker(false);
    let resolved = crate::spec::credentials::ResolvedCredential {
        host: "127.0.0.1".into(),
        header: String::new(),
        value: String::new(),
        reload: None,
        sigv4: Some(crate::spec::credentials::ResolvedSigV4 {
            region: "eu-west-1".into(),
            service: "bedrock".into(),
            access_key_id: "AKIDEXAMPLE".into(),
            secret_access_key: "secret".into(),
            session_token: None,
        }),
    };
    let signing = super::super::super::Credential::from_resolved(&resolved).unwrap();
    let held = server_at(&server.url("127.0.0.1"), true).with_credential(signing);

    upstream(&broker, held, modern())
        .fetch_tools()
        .await
        .unwrap();

    let authorization = server.seen()[0].headers["authorization"]
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        authorization.starts_with("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"),
        "{authorization}"
    );
    assert!(server.seen()[0].headers.contains_key("x-amz-date"));
}

#[tokio::test]
async fn a_stdio_servers_tool_list_is_read_over_its_pipes_and_reaches_no_url() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let (broker_stdin, server_stdin) = tokio::io::duplex(1 << 16);
    let (mut server_stdout, broker_stdout) = tokio::io::duplex(1 << 16);
    let connection = super::super::StdioConnection::new("a.mcp.files", broker_stdin, broker_stdout);
    let server = McpServer::stdio("files", &["tool0"], connection).unwrap();
    let broker = broker(true);
    let answering = tokio::spawn(async move {
        let mut lines = tokio::io::BufReader::new(server_stdin).lines();
        let line = lines.next_line().await.unwrap().unwrap();
        let request: Value = serde_json::from_str(&line).unwrap();
        let reply = answer(&request, json!({"tools": [{"name": "tool0"}]}));
        server_stdout
            .write_all(format!("{reply}\n").as_bytes())
            .await
            .unwrap();
        request
    });

    let pages = upstream(&broker, server, modern())
        .fetch_tools()
        .await
        .unwrap();

    assert_eq!(pages[0]["tools"][0]["name"], "tool0");
    assert_eq!(answering.await.unwrap()["method"], "tools/list");
}

#[tokio::test]
async fn a_stdio_server_that_is_not_running_cannot_be_sent_anything() {
    let spec = crate::spec::mcp::McpServerSpec {
        command: "/usr/bin/files-mcp".into(),
        ..Default::default()
    };
    let server = McpServer::from_spec("files", &spec).unwrap();
    let broker = broker(true);
    let err = upstream(&broker, server, modern())
        .fetch_tools()
        .await
        .unwrap_err();
    assert_eq!(err, FetchError::Failed(NOT_RUNNING.into()));
}
