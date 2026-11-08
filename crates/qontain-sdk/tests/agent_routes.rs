use qontain_sdk::{AgentBuilder, AgentError, sign_delivery};
use serde_json::{Value, json};

const WIRE_KEY: &str = "qontain-test-wire-key-0123456789abcdef";

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Headers the broker would send, signed with `key`.
fn signed(
    request: reqwest::RequestBuilder,
    key: &str,
    path: &str,
    body: &[u8],
    timestamp: u64,
    delivery: &str,
) -> reqwest::RequestBuilder {
    let ts = timestamp.to_string();
    request
        .header("x-qontain-source-agent", "coder")
        .header("x-qontain-channel", "findings")
        .header("x-qontain-timestamp", &ts)
        .header("x-qontain-delivery", delivery)
        .header(
            "x-qontain-signature",
            sign_delivery(key, "POST", path, "coder", "findings", &ts, delivery, body),
        )
}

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
            .wire_key(WIRE_KEY)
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

    let sign = |body: &'static [u8], delivery: &str| {
        let request = post("/channels/findings", body);
        signed(
            request,
            WIRE_KEY,
            "/channels/findings",
            body,
            now(),
            delivery,
        )
    };
    let channel: Value = sign(br#"{"n": 2}"#, "d-1")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(channel, json!({"from": "coder", "got": {"n": 2}}));

    let empty: Value = sign(b"", "d-2").send().await.unwrap().json().await.unwrap();
    assert_eq!(empty, json!({"from": "coder", "got": null}));

    let not_json = sign(b"{oops", "d-3").send().await.unwrap();
    assert_eq!(not_json.status(), 400);

    let too_big = http
        .post(format!("{url}/echo"))
        .body(vec![0u8; qontain_sdk::agent::MAX_BODY_BYTES + 1])
        .send()
        .await
        .unwrap();
    assert_eq!(too_big.status(), 413);
}

#[tokio::test]
async fn forged_unsigned_stale_and_replayed_deliveries_never_reach_the_handler() {
    let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = calls.clone();
    let url = start(AgentBuilder::new("writer").wire_key(WIRE_KEY).channel(
        "findings",
        move |message, source| {
            seen.lock().unwrap().push((message, source));
            let ok: Result<Value, AgentError> = Ok(json!({"ok": true}));
            async move { ok }
        },
    ))
    .await;
    let http = reqwest::Client::new();
    let path = "/channels/findings";
    let body: &[u8] = br#"{"n": 1}"#;
    let request = || http.post(format!("{url}{path}")).body(body);
    let refused = |response: reqwest::Response| async move {
        let status = response.status().as_u16();
        let reply: Value = response.json().await.unwrap();
        let why = reply["error"]["message"].as_str().map(str::to_string);
        (status, why.unwrap_or_else(|| panic!("{status} {reply}")))
    };

    let unsigned = request().header("x-qontain-source-agent", "researcher");
    let (status, why) = refused(unsigned.send().await.unwrap()).await;
    assert_eq!((status, why.as_str()), (401, "unsigned wire delivery"));

    let forged = signed(
        request(),
        "an-attacker-guess-0123456789abcdef",
        path,
        body,
        now(),
        "d-1",
    );
    let (status, why) = refused(forged.send().await.unwrap()).await;
    assert_eq!(
        (status, why.as_str()),
        (401, "invalid wire delivery signature")
    );

    let spoofed = signed(request(), WIRE_KEY, path, body, now(), "d-2")
        .header("x-qontain-source-agent", "boss");
    assert_eq!(refused(spoofed.send().await.unwrap()).await.0, 401);

    let tampered = signed(
        http.post(format!("{url}{path}")),
        WIRE_KEY,
        path,
        body,
        now(),
        "d-3",
    )
    .body(&br#"{"n": 2}"#[..]);
    assert_eq!(refused(tampered.send().await.unwrap()).await.0, 401);

    let stale = signed(request(), WIRE_KEY, path, body, now() - 301, "d-4");
    let (_, why) = refused(stale.send().await.unwrap()).await;
    assert_eq!(why, "stale wire delivery");
    assert!(calls.lock().unwrap().is_empty());

    let good = || signed(request(), WIRE_KEY, path, body, now(), "d-5");
    assert_eq!(good().send().await.unwrap().status(), 200);
    let (_, why) = refused(good().send().await.unwrap()).await;
    assert_eq!(why, "replayed wire delivery");
    assert_eq!(
        *calls.lock().unwrap(),
        vec![(json!({"n": 1}), Some("coder".to_string()))]
    );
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
    let request = http.post(format!("{url}/channels/findings")).body(body);
    let response = signed(request, WIRE_KEY, "/channels/findings", body, now(), "d-1")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 401);
    let reply: Value = response.json().await.unwrap();
    assert!(
        reply["error"]["message"]
            .as_str()
            .unwrap()
            .contains("QONTAIN_WIRE_KEY")
    );
    let run = http
        .post(format!("{url}/run"))
        .body("x")
        .send()
        .await
        .unwrap();
    assert_eq!(run.status(), 200);
}
