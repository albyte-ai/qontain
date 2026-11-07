use qontain_sdk::{AgentBuilder, AgentError};
use serde_json::{Value, json};

#[tokio::test]
async fn serve_errors_on_duplicate_path() {
    let agent = AgentBuilder::new("a")
        .port(0)
        .handler("/x", |b| async move { b })
        .handler("/x", |b| async move { b })
        .build();
    let err = agent.serve().await.unwrap_err().to_string();
    assert!(err.contains("Duplicate handler path"), "got: {err}");
}

#[tokio::test]
async fn serve_errors_on_path_without_leading_slash() {
    let agent = AgentBuilder::new("a")
        .port(0)
        .handler("noslash", |b| async move { b })
        .build();
    let err = agent.serve().await.unwrap_err().to_string();
    assert!(err.contains("must start with '/'"), "got: {err}");
}

#[tokio::test]
async fn serve_errors_on_reserved_health_path() {
    let agent = AgentBuilder::new("a")
        .port(0)
        .handler("/health", |b| async move { b })
        .build();
    let err = agent.serve().await.unwrap_err().to_string();
    assert!(err.contains("reserved"), "got: {err}");
}

async fn start(builder: AgentBuilder) -> String {
    let bound = builder.port(0).build().bind().await.unwrap();
    let url = format!("http://127.0.0.1:{}", bound.local_addr().port());
    tokio::spawn(bound.serve());
    url
}

#[tokio::test]
async fn handlers_and_channels_are_invoked() {
    let url = start(
        AgentBuilder::new("a")
            .handler("/echo", |b| async move { b })
            .handler("/json", |b: Vec<u8>| async move {
                let n: Value = serde_json::from_slice(&b).unwrap();
                json!({"double": n.as_i64().unwrap() * 2})
            })
            .handler("/fail", |_| async move {
                Err::<Value, _>(AgentError::new(422, "need a number"))
            })
            .channel("findings", |message, source| async move {
                Ok::<_, AgentError>(json!({"from": source, "got": message}))
            }),
    )
    .await;
    let http = reqwest::Client::new();
    let post = |path: &str, body: &'static [u8]| http.post(format!("{url}{path}")).body(body);

    let health = http.get(format!("{url}/health")).send().await.unwrap();
    assert_eq!(health.text().await.unwrap(), "ok");

    let echo = post("/echo", b"\x00raw").send().await.unwrap();
    assert_eq!(&echo.bytes().await.unwrap()[..], b"\x00raw");

    let json: Value = post("/json", b"21")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(json, json!({"double": 42}));

    let fail = post("/fail", b"x").send().await.unwrap();
    assert_eq!(fail.status(), 422);
    let body: Value = fail.json().await.unwrap();
    assert_eq!(body["error"]["message"], "need a number");

    let channel: Value = post("/channels/findings", br#"{"n": 2}"#)
        .header("x-qontain-source-agent", "coder")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(channel, json!({"from": "coder", "got": {"n": 2}}));

    let anonymous: Value = post("/channels/findings", b"")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(anonymous, json!({"from": null, "got": null}));

    let not_json = post("/channels/findings", b"{oops").send().await.unwrap();
    assert_eq!(not_json.status(), 400);

    let too_big = http
        .post(format!("{url}/echo"))
        .body(vec![0u8; qontain_sdk::agent::MAX_BODY_BYTES + 1])
        .send()
        .await
        .unwrap();
    assert_eq!(too_big.status(), 413);
}
