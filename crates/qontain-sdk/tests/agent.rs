use qontain_sdk::agent::{DEFAULT_HOST, DEFAULT_PORT, MAX_BODY_BYTES};
use qontain_sdk::{AgentBuilder, AgentError, sign_delivery};
use reqwest::StatusCode;
use rstest::rstest;
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

const WIRE_KEY: &str = "qontain-test-wire-key-0123456789abcdef";
const CHANNEL_PATH: &str = "/channels/findings";

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// `request` with the headers the broker would send, signed with `key`.
fn signed(
    request: reqwest::RequestBuilder,
    key: &str,
    body: &[u8],
    timestamp: u64,
    delivery: &str,
) -> reqwest::RequestBuilder {
    let ts = timestamp.to_string();
    let signature = sign_delivery(
        key,
        "POST",
        CHANNEL_PATH,
        "coder",
        "findings",
        &ts,
        delivery,
        body,
    );
    request
        .header("x-qontain-source-agent", "coder")
        .header("x-qontain-channel", "findings")
        .header("x-qontain-timestamp", &ts)
        .header("x-qontain-delivery", delivery)
        .header("x-qontain-signature", signature)
}

/// Serve `builder` on 127.0.0.1 and a free port; its base URL.
async fn start(builder: AgentBuilder) -> String {
    let bound = builder
        .host(IpAddr::V4(Ipv4Addr::LOCALHOST))
        .port(0)
        .build()
        .bind()
        .await
        .unwrap();
    let url = format!("http://{}", bound.local_addr());
    tokio::spawn(bound.serve());
    url
}

/// An agent with one handler per reply type.
async fn replies() -> String {
    start(
        AgentBuilder::new("a")
            .handler("/bytes", |b| async move { b })
            .handler("/text", |_| async move {
                Ok::<_, AgentError>(String::from("text"))
            })
            .handler("/json", |b: Vec<u8>| async move {
                let n: Value = serde_json::from_slice(&b).unwrap();
                json!({"double": n.as_i64().unwrap() * 2})
            })
            .handler("/null", |_| async move { Value::Null })
            .handler("/unit", |_| async move {})
            .handler("/fail", |_| async move {
                Err::<Value, _>(AgentError::new(422, "need a number"))
            })
            .handler("/bad-status", |_| async move {
                Err::<Value, _>(AgentError::new(1000, "not a status"))
            }),
    )
    .await
}

#[rstest]
#[case::duplicate("/x", "/x", "Duplicate handler path \"/x\"")]
#[case::no_leading_slash("/x", "noslash", "Handler path \"noslash\" must start with '/'")]
#[case::reserved_health("/x", "/health", "Handler path '/health' is reserved")]
#[tokio::test]
async fn invalid_handler_paths_are_errors_not_panics(
    #[case] first: &str,
    #[case] second: &str,
    #[case] reason: &str,
) {
    let agent = AgentBuilder::new("a")
        .port(0)
        .handler(first, |b| async move { b })
        .handler(second, |b| async move { b })
        .build();
    let err = agent.serve().await.unwrap_err().to_string();
    assert!(err.starts_with(reason), "got: {err}");
}

#[test]
fn agents_listen_on_every_interface_on_8080_by_default() {
    let agent = AgentBuilder::new("a").build();
    assert_eq!((agent.name.as_str(), agent.port), ("a", 8080));
    assert_eq!(
        (DEFAULT_HOST, DEFAULT_PORT),
        (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080)
    );
}

#[tokio::test]
async fn the_health_check_answers_ok() {
    let url = start(AgentBuilder::new("a")).await;
    let health = reqwest::get(format!("{url}/health")).await.unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(health.text().await.unwrap(), "ok");
}

#[rstest]
#[case::bytes(
    "/bytes",
    b"\x00raw",
    200,
    Some("application/octet-stream"),
    b"\x00raw"
)]
#[case::text("/text", b"", 200, Some("text/plain; charset=utf-8"), b"text")]
#[case::json("/json", b"21", 200, Some("application/json"), br#"{"double":42}"#)]
#[case::json_null("/null", b"", 204, None, b"")]
#[case::unit("/unit", b"", 204, None, b"")]
#[case::agent_error(
    "/fail",
    b"",
    422,
    Some("application/json"),
    br#"{"error":{"message":"need a number","type":"agent_error"}}"#
)]
#[case::invalid_status_is_500(
    "/bad-status",
    b"",
    500,
    Some("application/json"),
    br#"{"error":{"message":"not a status","type":"agent_error"}}"#
)]
#[tokio::test]
async fn each_reply_type_becomes_its_status_content_type_and_body(
    #[case] path: &str,
    #[case] body: &'static [u8],
    #[case] status: u16,
    #[case] content_type: Option<&str>,
    #[case] expected: &[u8],
) {
    let url = replies().await;
    let response = reqwest::Client::new()
        .post(format!("{url}{path}"))
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), status);
    let header = response
        .headers()
        .get("content-type")
        .map(|v| v.to_str().unwrap().to_string());
    assert_eq!(header.as_deref(), content_type);
    assert_eq!(&response.bytes().await.unwrap()[..], expected);
}

#[tokio::test]
async fn bodies_over_the_limit_are_refused_with_413() {
    let url = replies().await;
    let response = reqwest::Client::new()
        .post(format!("{url}/bytes"))
        .body(vec![0u8; MAX_BODY_BYTES + 1])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

/// An agent whose `findings` channel records what it receives.
async fn recording() -> (String, Arc<Mutex<Vec<(Value, Option<String>)>>>) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let seen = calls.clone();
    let url = start(AgentBuilder::new("writer").wire_key(WIRE_KEY).channel(
        "findings",
        move |message, source| {
            seen.lock().unwrap().push((message, source));
            async move { json!({"ok": true}) }
        },
    ))
    .await;
    (url, calls)
}

#[rstest]
#[case::object(br#"{"n": 2}"#, json!({"n": 2}))]
#[case::empty_is_null(b"", Value::Null)]
#[tokio::test]
async fn signed_deliveries_reach_the_channel_with_their_sender(
    #[case] body: &'static [u8],
    #[case] message: Value,
) {
    let (url, calls) = recording().await;
    let request = reqwest::Client::new()
        .post(format!("{url}{CHANNEL_PATH}"))
        .body(body);
    let response = signed(request, WIRE_KEY, body, now(), "d-1")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        *calls.lock().unwrap(),
        vec![(message, Some("coder".to_string()))]
    );
}

#[tokio::test]
async fn a_signed_delivery_that_is_not_json_is_refused_with_400() {
    let (url, calls) = recording().await;
    let body: &[u8] = b"{oops";
    let request = reqwest::Client::new()
        .post(format!("{url}{CHANNEL_PATH}"))
        .body(body);
    let response = signed(request, WIRE_KEY, body, now(), "d-1")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(calls.lock().unwrap().is_empty());
}

/// How a delivery is altered on its way in.
#[derive(Debug, Clone, Copy)]
enum Tamper {
    Unsigned,
    OtherKey,
    SpoofedSender,
    OtherBody,
    Stale,
}

#[rstest]
#[case::unsigned(Tamper::Unsigned, "unsigned wire delivery")]
#[case::forged(Tamper::OtherKey, "invalid wire delivery signature")]
#[case::spoofed_sender(Tamper::SpoofedSender, "unsigned wire delivery")]
#[case::tampered_body(Tamper::OtherBody, "invalid wire delivery signature")]
#[case::stale(Tamper::Stale, "stale wire delivery")]
#[tokio::test]
async fn refused_deliveries_get_401_and_never_reach_the_channel(
    #[case] tamper: Tamper,
    #[case] reason: &str,
) {
    let (url, calls) = recording().await;
    let body: &[u8] = br#"{"n": 1}"#;
    let request = reqwest::Client::new().post(format!("{url}{CHANNEL_PATH}"));
    let request = match tamper {
        Tamper::Unsigned => request.header("x-qontain-source-agent", "researcher"),
        Tamper::OtherKey => signed(request, "an-attacker-guess", body, now(), "d-1"),
        Tamper::SpoofedSender => {
            signed(request, WIRE_KEY, body, now(), "d-1").header("x-qontain-source-agent", "boss")
        }
        Tamper::OtherBody => signed(request, WIRE_KEY, b"{}", now(), "d-1"),
        Tamper::Stale => signed(request, WIRE_KEY, body, now() - 301, "d-1"),
    };
    let response = request.body(body).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let reply: Value = response.json().await.unwrap();
    assert_eq!(reply["error"]["message"], reason);
    assert!(calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_replayed_delivery_is_refused_after_the_first() {
    let (url, calls) = recording().await;
    let body: &[u8] = br#"{"n": 1}"#;
    let http = reqwest::Client::new();
    let send = || {
        signed(
            http.post(format!("{url}{CHANNEL_PATH}")).body(body),
            WIRE_KEY,
            body,
            now(),
            "d-1",
        )
        .send()
    };
    assert_eq!(send().await.unwrap().status(), StatusCode::OK);
    let replay = send().await.unwrap();
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    let reply: Value = replay.json().await.unwrap();
    assert_eq!(reply["error"]["message"], "replayed wire delivery");
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn without_a_wire_key_channels_refuse_everything_but_handlers_work() {
    let url = start(
        AgentBuilder::new("writer")
            .wire_key("")
            .handler("/run", |b| async move { b })
            .channel("findings", |_, _| async move {
                panic!("handler ran");
                #[allow(unreachable_code)]
                ()
            }),
    )
    .await;
    let http = reqwest::Client::new();
    let body: &[u8] = b"{}";
    let request = http.post(format!("{url}{CHANNEL_PATH}")).body(body);
    let response = signed(request, WIRE_KEY, body, now(), "d-1")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let reply: Value = response.json().await.unwrap();
    assert_eq!(
        reply["error"]["message"],
        "QONTAIN_WIRE_KEY is not set: wire deliveries cannot be verified"
    );
    let run = http
        .post(format!("{url}/run"))
        .body("x")
        .send()
        .await
        .unwrap();
    assert_eq!(run.status(), StatusCode::OK);
}

#[test]
fn agent_errors_print_their_message_and_status() {
    assert_eq!(AgentError::bad_request("no").to_string(), "no (HTTP 400)");
}
