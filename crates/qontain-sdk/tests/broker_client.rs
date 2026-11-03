use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use qontain_sdk::{Broker, BrokerError, DenialKind};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

type Seen = Arc<Mutex<Vec<(String, Option<String>, Value)>>>;

fn denial(status: u16, message: &str) -> (u16, Value) {
    (
        status,
        json!({"error": {"type": "qontain_egress_denied", "message": message, "detail": {"status": status}}}),
    )
}

/// Answers POST /tools/{name} from `replies`, recording each request.
async fn fake_broker(replies: Vec<(&'static str, (u16, Value))>) -> (String, Seen) {
    let seen: Seen = Arc::default();
    let mut router = Router::new();
    for (path, (status, body)) in replies {
        let seen = seen.clone();
        router = router.route(
            path,
            post(move |headers: HeaderMap, payload: axum::body::Bytes| {
                let seen = seen.clone();
                let body = body.clone();
                async move {
                    let auth = headers
                        .get("authorization")
                        .map(|v| v.to_str().unwrap().to_string());
                    let payload = serde_json::from_slice(&payload).unwrap_or(Value::Null);
                    seen.lock().unwrap().push((path.to_string(), auth, payload));
                    (StatusCode::from_u16(status).unwrap(), axum::Json(body))
                }
            }),
        );
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (url, seen)
}

#[tokio::test]
async fn call_tool_and_send_post_json_with_the_bearer_token() {
    let (url, seen) = fake_broker(vec![
        ("/tools/web-search", (200, json!({"hits": 3}))),
        ("/channels/findings", (200, json!({"ack": true}))),
    ])
    .await;
    let broker = Broker::new(&url, Some("secret".into()));

    let hits = broker
        .call_tool("web-search", &json!({"q": "rust"}))
        .await
        .unwrap();
    assert_eq!(hits, json!({"hits": 3}));
    let ack = broker.send("findings", &json!({"n": 1})).await.unwrap();
    assert_eq!(ack, json!({"ack": true}));

    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].0, "/tools/web-search");
    assert_eq!(seen[0].1.as_deref(), Some("Bearer secret"));
    assert_eq!(seen[0].2, json!({"q": "rust"}));
}

#[tokio::test]
async fn no_token_sends_no_authorization_header() {
    let (url, seen) = fake_broker(vec![("/tools/t", (200, Value::Null))]).await;
    assert_eq!(
        Broker::new(&url, Some(String::new()))
            .call_tool("t", &())
            .await
            .unwrap(),
        Value::Null
    );
    assert_eq!(seen.lock().unwrap()[0].1, None);
}

#[tokio::test]
async fn broker_denials_carry_their_kind_status_and_detail() {
    let cases = [
        ("/tools/a", 401, DenialKind::Auth),
        ("/tools/b", 403, DenialKind::Policy),
        ("/tools/c", 410, DenialKind::ReplayExhausted),
        ("/tools/d", 422, DenialKind::Schema),
        ("/tools/e", 429, DenialKind::Budget),
        ("/tools/f", 501, DenialKind::ToolUnavailable),
        ("/tools/g", 502, DenialKind::Upstream),
        ("/tools/h", 503, DenialKind::Unavailable),
        ("/tools/i", 418, DenialKind::Other),
    ];
    let (url, _) = fake_broker(
        cases
            .iter()
            .map(|&(path, status, _)| (path, denial(status, "no")))
            .collect(),
    )
    .await;
    let broker = Broker::new(&url, None);
    for (path, status, kind) in cases {
        let name = path.rsplit('/').next().unwrap();
        match broker.call_tool(name, &()).await {
            Err(BrokerError::Denied {
                kind: k,
                status: s,
                message,
                detail,
            }) => {
                assert_eq!((k, s, message.as_str()), (kind, status, "no"), "{path}");
                assert_eq!(detail, Some(json!({"status": status})));
            }
            other => panic!("{path}: expected a denial, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn errors_that_are_not_broker_denials_keep_their_status() {
    let (url, _) = fake_broker(vec![(
        "/tools/x",
        (
            404,
            json!({"error": {"type": "not_found", "message": "nope"}}),
        ),
    )])
    .await;
    let err = Broker::new(&url, None)
        .call_tool("x", &())
        .await
        .unwrap_err();
    assert_eq!(err.denial(), None);
    assert!(matches!(err, BrokerError::Status { status: 404, ref message } if message == "nope"));
}

#[tokio::test]
async fn unreachable_broker_is_a_transport_error() {
    let err = Broker::new("http://127.0.0.1:1", None)
        .call_tool("t", &())
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::Transport(_)), "{err:?}");
}

#[test]
fn egress_urls_and_trailing_slashes() {
    let broker = Broker::new("http://169.254.169.253/", None);
    assert_eq!(broker.url(), "http://169.254.169.253");
    assert_eq!(
        broker.egress_url("api.anthropic.com", "/v1/messages"),
        "http://169.254.169.253/egress/api.anthropic.com/v1/messages"
    );
}

#[test]
fn from_env_without_a_broker_explains_why() {
    // Only this test touches QONTAIN_BROKER in this binary.
    unsafe { std::env::remove_var("QONTAIN_BROKER") };
    let err = Broker::from_env().unwrap_err();
    assert!(err.to_string().contains("QONTAIN_BROKER is not set"));
}
