use super::*;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};

const PRINCIPAL: &str = "researcher.mcp.files";
const PIPE_BYTES: usize = 1 << 16;

/// The server's side of a connection's pipes.
struct Server {
    stdin: tokio::io::Lines<BufReader<DuplexStream>>,
    stdout: DuplexStream,
}

impl Server {
    /// The next message the broker wrote.
    async fn read(&mut self) -> Value {
        let line = self.stdin.next_line().await.unwrap().expect("a message");
        serde_json::from_str(&line).unwrap()
    }

    async fn write(&mut self, message: &Value) {
        self.write_line(&message.to_string()).await;
    }

    async fn write_line(&mut self, line: &str) {
        self.stdout.write_all(line.as_bytes()).await.unwrap();
        self.stdout.write_all(b"\n").await.unwrap();
    }
}

fn connected() -> (StdioConnection, Server) {
    crate::runtime::testing::trace_everything();
    let (broker_stdin, server_stdin) = tokio::io::duplex(PIPE_BYTES);
    let (server_stdout, broker_stdout) = tokio::io::duplex(PIPE_BYTES);
    let connection = StdioConnection::new(PRINCIPAL, broker_stdin, broker_stdout);
    let server = Server {
        stdin: BufReader::new(server_stdin).lines(),
        stdout: server_stdout,
    };
    (connection, server)
}

fn request(id: Value, method: &str) -> Vec<u8> {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": {}})
        .to_string()
        .into_bytes()
}

fn result(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

async fn post(connection: &StdioConnection, body: &[u8]) -> reqwest::Response {
    connection.exchange(&Method::POST, body).await.unwrap()
}

async fn json_of(response: reqwest::Response) -> Value {
    serde_json::from_str(&response.text().await.unwrap()).unwrap()
}

#[tokio::test]
async fn a_request_is_sent_under_an_id_of_its_own_and_answered_under_the_agents() {
    let (connection, mut server) = connected();
    let call = tokio::spawn({
        let connection = connection.clone();
        async move { post(&connection, &request(json!("agent-7"), "tools/list")).await }
    });

    let sent = server.read().await;
    assert_eq!(sent["method"], "tools/list");
    assert!(sent["id"].is_u64(), "{sent}");
    server
        .write(&result(&sent["id"], json!({"tools": []})))
        .await;

    let response = call.await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_TYPE], JSON_CONTENT_TYPE);
    assert_eq!(
        json_of(response).await,
        result(&json!("agent-7"), json!({"tools": []}))
    );
}

#[tokio::test]
async fn two_requests_with_the_same_id_each_get_their_own_answer_in_any_order() {
    let (connection, mut server) = connected();
    let first = tokio::spawn({
        let connection = connection.clone();
        async move { post(&connection, &request(json!(1), "ping")).await }
    });
    let first_sent = server.read().await;
    let second = tokio::spawn({
        let connection = connection.clone();
        async move { post(&connection, &request(json!(1), "ping")).await }
    });
    let second_sent = server.read().await;
    assert_ne!(first_sent["id"], second_sent["id"]);

    server
        .write(&result(&second_sent["id"], json!({"n": 2})))
        .await;
    server
        .write(&result(&first_sent["id"], json!({"n": 1})))
        .await;

    assert_eq!(json_of(first.await.unwrap()).await["result"]["n"], 1);
    assert_eq!(json_of(second.await.unwrap()).await["result"]["n"], 2);
}

#[tokio::test]
async fn a_notification_is_written_as_is_and_accepted() {
    let (connection, mut server) = connected();
    let notification = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});

    let response = post(&connection, notification.to_string().as_bytes()).await;

    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(response.text().await.unwrap(), "");
    assert_eq!(server.read().await, notification);
}

#[tokio::test]
async fn ending_a_session_reaches_nothing_and_is_no_content() {
    let (connection, server) = connected();
    drop(server);
    let response = connection.exchange(&Method::DELETE, b"").await.unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_body_that_is_not_json_rpc_is_not_sent() {
    let (connection, _server) = connected();
    let err = connection
        .exchange(&Method::POST, b"not json")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("only JSON-RPC"), "{err}");
}

#[tokio::test]
async fn a_request_from_the_server_is_refused_as_method_not_found() {
    let (_connection, mut server) = connected();
    server
        .write(&json!({"jsonrpc": "2.0", "id": "s-1", "method": "sampling/createMessage"}))
        .await;

    let refusal = server.read().await;

    assert_eq!(refusal["id"], "s-1");
    assert_eq!(refusal["error"]["code"], Reason::MethodNotAllowed.code());
    assert!(
        refusal["error"]["message"]
            .as_str()
            .unwrap()
            .contains("does not relay sampling/createMessage"),
        "{refusal}"
    );
}

#[tokio::test]
async fn what_the_server_sends_unasked_is_ignored_and_answers_still_arrive() {
    let (connection, mut server) = connected();
    let call = tokio::spawn({
        let connection = connection.clone();
        async move { post(&connection, &request(json!(9), "tools/list")).await }
    });
    let sent = server.read().await;

    server.write_line("this is not JSON-RPC").await;
    server
        .write(&json!({"jsonrpc": "2.0", "method": "notifications/message", "params": {}}))
        .await;
    server.write(&result(&json!(4242), json!({}))).await;
    server
        .write(&result(&json!("a-string-id"), json!({})))
        .await;
    server
        .write(&result(&sent["id"], json!({"ok": true})))
        .await;

    assert_eq!(json_of(call.await.unwrap()).await["result"]["ok"], true);
    assert!(connection.is_open());
}

#[tokio::test]
async fn a_server_that_exits_mid_call_answers_502_and_then_nothing_is_sent() {
    let (connection, mut server) = connected();
    let call = tokio::spawn({
        let connection = connection.clone();
        async move { post(&connection, &request(json!(1), "tools/call")).await }
    });
    server.read().await;

    drop(server);
    connection.closed().await;

    assert_eq!(call.await.unwrap().status(), StatusCode::BAD_GATEWAY);
    assert!(!connection.is_open());
    let err = connection
        .exchange(&Method::POST, &request(json!(2), "ping"))
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), EXITED);
}

#[tokio::test]
async fn once_stdout_ends_nothing_more_is_sent_even_with_stdin_open() {
    let (connection, server) = connected();
    let Server { mut stdin, stdout } = server;
    drop(stdout);
    connection.closed().await;

    let err = connection
        .exchange(&Method::POST, &request(json!(1), "ping"))
        .await
        .unwrap_err();

    assert_eq!(err.to_string(), EXITED);
    connection.close_stdin().await;
    assert!(
        stdin.next_line().await.unwrap().is_none(),
        "nothing was written"
    );
}

#[tokio::test]
async fn a_server_whose_stdin_is_gone_cannot_be_sent_anything() {
    let (connection, server) = connected();
    drop(server.stdin);
    let notification = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});

    for body in [
        request(json!(1), "ping"),
        notification.to_string().into_bytes(),
    ] {
        let err = connection.exchange(&Method::POST, &body).await.unwrap_err();
        assert_eq!(err.to_string(), EXITED);
    }
    assert!(connection.shared.lock_pending().waiters.is_empty());
}

#[tokio::test]
async fn closing_stdin_ends_what_the_server_reads() {
    let (connection, mut server) = connected();
    connection.close_stdin().await;
    connection.close_stdin().await;
    assert!(server.stdin.next_line().await.unwrap().is_none());
    let err = connection
        .exchange(&Method::POST, &request(json!(1), "ping"))
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), EXITED);
}

#[tokio::test]
async fn a_server_that_never_answers_times_out_with_504() {
    let (broker_stdin, server_stdin) = tokio::io::duplex(PIPE_BYTES);
    let (_server_stdout, broker_stdout) = tokio::io::duplex(PIPE_BYTES);
    let connection = StdioConnection::with_answer_timeout(
        PRINCIPAL,
        broker_stdin,
        broker_stdout,
        std::time::Duration::from_millis(20),
    );
    let mut server = Server {
        stdin: BufReader::new(server_stdin).lines(),
        stdout: tokio::io::duplex(1).0,
    };
    let call = tokio::spawn({
        let connection = connection.clone();
        async move { post(&connection, &request(json!(1), "tools/call")).await }
    });
    server.read().await;

    assert_eq!(call.await.unwrap().status(), StatusCode::GATEWAY_TIMEOUT);
    assert!(connection.shared.lock_pending().waiters.is_empty());
}

#[tokio::test]
async fn a_message_over_the_body_limit_stops_the_reading() {
    let (connection, mut server) = connected();
    let writer = tokio::spawn(async move {
        let long = vec![b'x'; DEFAULT_MAX_BODY_BYTES + 1];
        let _ = server.stdout.write_all(&long).await;
        server
    });
    connection.closed().await;
    assert!(!connection.is_open());
    drop(writer.await.unwrap());
}

#[tokio::test]
async fn a_line_is_read_across_chunks_and_a_last_one_needs_no_delimiter() {
    let input: &[u8] = b"first line\nsecond";
    let mut reader = BufReader::with_capacity(4, input);
    assert_eq!(
        read_line(&mut reader, 64).await,
        Line::Message(b"first line".to_vec())
    );
    assert_eq!(
        read_line(&mut reader, 64).await,
        Line::Message(b"second".to_vec())
    );
    assert_eq!(read_line(&mut reader, 64).await, Line::End);
}

#[tokio::test]
async fn a_line_is_too_long_only_past_the_limit() {
    let mut exact = BufReader::new(&b"abcd\n"[..]);
    assert_eq!(
        read_line(&mut exact, 4).await,
        Line::Message(b"abcd".to_vec())
    );
    let mut over = BufReader::with_capacity(2, &b"abcde\n"[..]);
    assert_eq!(read_line(&mut over, 4).await, Line::TooLong);
}

#[tokio::test]
async fn a_connection_shows_its_principal_and_state_but_not_its_pipes() {
    let (connection, _server) = connected();
    let shown = format!("{connection:?}");
    assert!(shown.contains(PRINCIPAL), "{shown}");
    assert!(shown.contains("open: true"), "{shown}");
}

#[tokio::test]
async fn dropping_the_connection_stops_reading_the_servers_stdout() {
    let (connection, mut server) = connected();
    let clone = connection.clone();
    drop(connection);
    drop(clone);

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while server.stdout.write_all(b"{}\n").await.is_ok() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "stdout is still read after the connection was dropped"
        );
        tokio::task::yield_now().await;
    }
}
