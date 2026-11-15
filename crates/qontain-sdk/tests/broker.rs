use axum::Router;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::IntoResponse;
use qontain_sdk::{Broker, BrokerError, DenialKind};
use rstest::rstest;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

/// One request the fake broker received.
#[derive(Debug, Clone)]
struct Received {
    path: String,
    token: Option<String>,
    authorization: Option<String>,
    content_type: Option<String>,
    body: Vec<u8>,
}

type Log = Arc<Mutex<Vec<Received>>>;

/// A broker answering every POST with `status` and the raw `body`,
/// recording each request.
async fn fake_broker(status: u16, body: &'static [u8]) -> (String, Log) {
    let log: Log = Arc::default();
    let seen = log.clone();
    let router = Router::new().fallback(
        move |uri: Uri, headers: HeaderMap, payload: axum::body::Bytes| {
            let seen = seen.clone();
            async move {
                let header =
                    |name: &str| headers.get(name).map(|v| v.to_str().unwrap().to_string());
                seen.lock().unwrap().push(Received {
                    path: uri.path().to_string(),
                    token: header("x-qontain-token"),
                    authorization: header("authorization"),
                    content_type: header("content-type"),
                    body: payload.to_vec(),
                });
                (StatusCode::from_u16(status).unwrap(), body).into_response()
            }
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (url, log)
}

fn only(log: &Log) -> Received {
    let log = log.lock().unwrap();
    assert_eq!(log.len(), 1, "{log:?}");
    log[0].clone()
}

#[tokio::test]
async fn tool_calls_post_json_with_the_broker_token_and_no_authorization() {
    let (url, log) = fake_broker(200, br#"{"hits": 3}"#).await;
    let broker = Broker::new(&url, Some("secret".into()));
    let hits = broker
        .call_tool("web-search", &json!({"q": "rust"}))
        .await
        .unwrap();
    assert_eq!(hits, json!({"hits": 3}));
    let request = only(&log);
    assert_eq!(request.path, "/tools/web-search");
    assert_eq!(request.token.as_deref(), Some("secret"));
    assert_eq!(
        request.authorization, None,
        "Authorization stays the agent's"
    );
    assert_eq!(request.content_type.as_deref(), Some("application/json"));
    assert_eq!(request.body, br#"{"q":"rust"}"#);
}

#[tokio::test]
async fn messages_go_to_their_channel_and_return_the_reply() {
    let (url, log) = fake_broker(200, br#"{"ack": true}"#).await;
    let ack = Broker::new(&url, None)
        .send("findings", &json!({"n": 1}))
        .await
        .unwrap();
    assert_eq!(ack, json!({"ack": true}));
    assert_eq!(only(&log).path, "/channels/findings");
}

#[rstest]
#[case::unreserved("a-Z_0.9~", "a-Z_0.9~")]
#[case::space_and_slash("a b/c", "a%20b%2Fc")]
#[case::query_and_fragment("x?y#z", "x%3Fy%23z")]
#[case::utf8("caf\u{e9}", "caf%C3%A9")]
#[tokio::test]
async fn tool_and_channel_names_are_one_path_segment(#[case] name: &str, #[case] encoded: &str) {
    let (url, log) = fake_broker(204, b"").await;
    Broker::new(&url, None).call_tool(name, &()).await.unwrap();
    assert_eq!(only(&log).path, format!("/tools/{encoded}"));
}

#[tokio::test]
async fn an_empty_token_sends_no_token_header_and_no_arguments_send_null() {
    let (url, log) = fake_broker(204, b"").await;
    let reply = Broker::new(&url, Some(String::new()))
        .call_tool("t", &())
        .await
        .unwrap();
    assert_eq!(reply, Value::Null, "an empty reply is null");
    let request = only(&log);
    assert_eq!(request.token, None);
    assert_eq!(request.body, b"null");
}

#[tokio::test]
async fn a_reply_that_is_not_json_is_returned_as_text() {
    let (url, _) = fake_broker(200, b"plain \xff text").await;
    let reply = Broker::new(&url, None).call_tool("t", &()).await.unwrap();
    assert_eq!(reply, Value::String("plain \u{fffd} text".into()));
}

#[rstest]
#[case::auth(401, DenialKind::Auth)]
#[case::policy(403, DenialKind::Policy)]
#[case::replay_divergence(409, DenialKind::ReplayDivergence)]
#[case::replay_exhausted(410, DenialKind::ReplayExhausted)]
#[case::schema(422, DenialKind::Schema)]
#[case::budget(429, DenialKind::Budget)]
#[case::tool_unavailable(501, DenialKind::ToolUnavailable)]
#[case::upstream(502, DenialKind::Upstream)]
#[case::unavailable(503, DenialKind::Unavailable)]
#[case::unknown_status(418, DenialKind::Other)]
#[tokio::test]
async fn broker_denials_carry_their_kind_status_message_and_detail(
    #[case] status: u16,
    #[case] kind: DenialKind,
) {
    let body = json!({"error": {"type": "qontain_egress_denied", "message": "no",
                                "detail": {"status": status}}});
    let body: &'static [u8] = serde_json::to_vec(&body).unwrap().leak();
    let (url, _) = fake_broker(status, body).await;
    let err = Broker::new(&url, None)
        .call_tool("t", &())
        .await
        .unwrap_err();
    assert_eq!(err.denial(), Some(kind));
    let BrokerError::Denied {
        status: got,
        message,
        detail,
        ..
    } = &err
    else {
        panic!("expected a denial, got {err:?}");
    };
    assert_eq!((*got, message.as_str()), (status, "no"));
    assert_eq!(detail, &Some(json!({"status": status})));
    assert_eq!(
        err.to_string(),
        format!("broker denied ({kind:?}): no (HTTP {status})")
    );
}

#[rstest]
#[case::other_error_type(br#"{"error": {"type": "not_found", "message": "nope"}}"#, "nope")]
#[case::text(b"bad gateway", "bad gateway")]
#[case::json_without_message(br#"{"oops": 1}"#, r#"{"oops":1}"#)]
#[tokio::test]
async fn errors_that_are_not_broker_denials_keep_their_status_and_message(
    #[case] body: &'static [u8],
    #[case] message: &str,
) {
    let (url, _) = fake_broker(404, body).await;
    let err = Broker::new(&url, None)
        .call_tool("x", &())
        .await
        .unwrap_err();
    assert_eq!(err.denial(), None);
    assert!(
        matches!(&err, BrokerError::Status { status: 404, message: m } if m == message),
        "{err:?}"
    );
    assert_eq!(err.to_string(), format!("{message} (HTTP 404)"));
}

#[tokio::test]
async fn an_unreachable_broker_is_a_transport_error() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let err = Broker::new(&url, None)
        .call_tool("t", &())
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::Transport(_)), "{err:?}");
    assert!(
        err.to_string().starts_with("broker request failed: "),
        "{err}"
    );
}

#[tokio::test]
async fn a_broker_that_never_answers_is_a_transport_error() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let _hold = tokio::spawn(async move {
        let _connection = listener.accept().await;
        std::future::pending::<()>().await;
    });
    let err = Broker::with_timeout(&url, None, std::time::Duration::from_millis(200))
        .call_tool("t", &())
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::Transport(_)), "{err:?}");
}

#[tokio::test]
async fn a_reply_cut_off_mid_body_is_a_transport_error() {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let (mut connection, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 4096];
        let _ = tokio::io::AsyncReadExt::read(&mut connection, &mut request).await;
        connection
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\npartial")
            .await
            .unwrap();
    });
    let err = Broker::new(&url, None)
        .call_tool("t", &())
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::Transport(_)), "{err:?}");
}

#[tokio::test]
async fn arguments_that_cannot_be_json_are_refused_before_sending() {
    let (url, log) = fake_broker(200, b"").await;
    let mut not_json = std::collections::HashMap::new();
    not_json.insert(vec![1u8], 1);
    let err = Broker::new(&url, None)
        .call_tool("t", &not_json)
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::Transport(_)), "{err:?}");
    assert!(log.lock().unwrap().is_empty());
}

#[test]
fn egress_urls_reach_the_host_through_the_broker() {
    let broker = Broker::new("http://169.254.169.253/", None);
    assert_eq!(broker.url(), "http://169.254.169.253");
    assert_eq!(
        broker.egress_url("api.anthropic.com", "/v1/messages"),
        "http://169.254.169.253/egress/api.anthropic.com/v1/messages"
    );
}

/// The only test in this binary that touches the environment.
#[test]
fn from_env_reads_the_broker_and_token_and_explains_a_missing_broker() {
    // SAFETY: no other test in this binary reads or writes the environment.
    unsafe {
        std::env::set_var("QONTAIN_BROKER", "http://broker/");
        std::env::set_var("QONTAIN_BROKER_TOKEN", "t");
    }
    assert_eq!(Broker::from_env().unwrap().url(), "http://broker");
    // SAFETY: as above.
    unsafe { std::env::remove_var("QONTAIN_BROKER") };
    let err = Broker::from_env().unwrap_err();
    assert!(matches!(err, BrokerError::NotConfigured));
    assert_eq!(
        err.to_string(),
        "QONTAIN_BROKER is not set; is this agent running under qontain with a broker?"
    );
    // SAFETY: as above.
    unsafe { std::env::remove_var("QONTAIN_BROKER_TOKEN") };
}
