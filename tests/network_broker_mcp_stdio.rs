//! `/mcp/{server}` for a stdio server (`src/network/broker/mcp/stdio.rs`):
//! the broker speaks newline-delimited JSON-RPC to the server's stdin and
//! stdout, behind exactly the checks a server at a URL gets: the agent
//! sees and calls only its allowlisted tools, within `max_tool_calls`,
//! every request is recorded as an MCP call, and the server's own requests
//! are refused. A server that exits answers nothing more: calls get a
//! JSON-RPC error. The server here is a real process (a Python script),
//! outside any sandbox; the sandbox is the runtime's, tested there.

mod common {
    pub mod network;
    pub mod stdio_mcp;
}

use common::network::{AGENT, LOOPBACK_IP, RunningBroker, wait_until};
use common::stdio_mcp::{COMMAND, CRASH_STATUS, PlainProcess, args, received};
use qontain::network::broker::{AgentPolicy, McpServer, StdioConnection};
use qontain::spec::{Budget, BudgetAction};
use qontain::state::events::{EventKind, Outcome};
use rstest::rstest;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;

const SERVER: &str = "issues";
const PRINCIPAL: &str = "agent.mcp.issues";
const MODERN: &str = "2026-07-28";
const LEGACY: &str = "2025-11-25";
const ALLOWED: [&str; 6] = ["search", "get_issue", "fail", "env", "ask", "crash"];
/// The variable the fake server's `env` tool reports.
const SECRET_VAR: &str = "ISSUES_TOKEN";
const SECRET: &str = "s3cret-for-the-server";

/// A broker with one agent granted the fake stdio server.
struct Stdio {
    broker: RunningBroker,
    process: Arc<PlainProcess>,
    log: PathBuf,
    /// Held open: the server writes a line to stderr for each request.
    _stderr: tokio::process::ChildStderr,
    _dir: tempfile::TempDir,
}

impl Stdio {
    async fn start(tools: &[&str], max_tool_calls: Option<u64>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("received.jsonl");
        let env = vec![
            ("PATH".into(), std::env::var("PATH").unwrap_or_default()),
            ("FAKE_MCP_LOG".into(), log.display().to_string()),
            ("FAKE_MCP_ENV_NAME".into(), SECRET_VAR.into()),
            (SECRET_VAR.into(), SECRET.into()),
        ];
        let (process, stdin, stdout, stderr) = PlainProcess::spawn(COMMAND, &args(), env);
        let connection = StdioConnection::new(PRINCIPAL, stdin, stdout);
        let server = McpServer::stdio(SERVER, tools, connection).unwrap();
        let policy = AgentPolicy {
            agent_name: AGENT.into(),
            source_ips: vec![LOOPBACK_IP.into()],
            mcp: vec![server],
            budget: max_tool_calls.map(|max| Budget {
                max_tool_calls: Some(max),
                on_exceed: BudgetAction::Stop,
                ..Default::default()
            }),
            ..Default::default()
        };
        let broker = RunningBroker::start(vec![policy], |b| b).await;
        Self {
            broker,
            process,
            log,
            _stderr: stderr,
            _dir: dir,
        }
    }

    /// The methods the server received, in order.
    fn received_methods(&self) -> Vec<String> {
        received(&self.log)
            .iter()
            .filter_map(|m| m["method"].as_str().map(String::from))
            .collect()
    }

    fn calls_received(&self) -> Vec<String> {
        received(&self.log)
            .iter()
            .filter(|m| m["method"] == "tools/call")
            .map(|m| m["params"]["name"].as_str().unwrap().to_string())
            .collect()
    }

    /// POST one message as a client of `version`, which writes `_meta`
    /// in the modern era; the status and the JSON answer, if any.
    async fn post(&self, version: &str, mut message: Value) -> (u16, Option<Value>) {
        if version == MODERN && message.get("id").is_some() {
            message["params"]["_meta"] = json!({"io.modelcontextprotocol/protocolVersion": MODERN});
        }
        let mut request = reqwest::Client::new()
            .post(self.broker.url(&format!("/mcp/{SERVER}")))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream");
        if message["method"] != "initialize" {
            request = request.header("mcp-protocol-version", version);
        }
        let response = request.body(message.to_string()).send().await.unwrap();
        let status = response.status().as_u16();
        let text = response.text().await.unwrap();
        (status, serde_json::from_str(&text).ok())
    }

    /// The answer to a modern request, which must come with HTTP 200.
    async fn call(&self, id: impl Into<Value>, method: &str, params: Value) -> Value {
        let request =
            json!({"jsonrpc": "2.0", "id": id.into(), "method": method, "params": params});
        let (status, answer) = self.post(MODERN, request).await;
        assert_eq!(status, 200, "{answer:?}");
        answer.expect("a JSON-RPC answer")
    }

    async fn call_tool(&self, id: impl Into<Value>, tool: &str) -> Value {
        self.call(
            id,
            "tools/call",
            json!({"name": tool, "arguments": {"query": "rust"}}),
        )
        .await
    }

    fn last_mcp_event(&self) -> qontain::state::events::Event {
        self.broker
            .events()
            .into_iter()
            .rfind(|e| e.kind == EventKind::Mcp)
            .expect("an mcp event")
    }
}

fn tool_names(answer: &Value) -> Vec<&str> {
    answer["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect()
}

fn denial(answer: &Value) -> &Value {
    &answer["error"]["data"]["qontain"]
}

#[tokio::test]
async fn an_unlisted_tool_of_a_stdio_server_is_absent_from_its_tools_list() {
    let stdio = Stdio::start(&["search", "get_issue"], None).await;

    let answer = stdio.call("list-1", "tools/list", json!({})).await;

    assert_eq!(answer["id"], "list-1");
    assert_eq!(tool_names(&answer), ["search", "get_issue"]);
    let event = stdio.last_mcp_event();
    assert_eq!(event.outcome(), Some(Outcome::Ok));
    assert_eq!(event.detail["transport"], "stdio");
    assert!(event.detail.get("url_host").is_none(), "{}", event.detail);
    let filtered: Vec<&str> = event.detail["filtered"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["name"].as_str().unwrap())
        .collect();
    assert!(filtered.contains(&"delete_repository"), "{filtered:?}");
}

#[tokio::test]
async fn a_call_to_an_unlisted_tool_never_reaches_the_stdio_server() {
    let stdio = Stdio::start(&["search"], None).await;
    stdio.call(1, "tools/list", json!({})).await;

    let answer = stdio.call_tool(2, "delete_repository").await;

    assert_eq!(answer["error"]["code"], -32602);
    assert_eq!(denial(&answer)["reason"], "mcp_tool_not_allowed");
    assert!(stdio.calls_received().is_empty());
    assert_eq!(
        stdio.last_mcp_event().outcome(),
        Some(Outcome::DeniedNotAllowed)
    );
}

#[rstest]
#[case::a_result("search", Some(false))]
#[case::is_error_true("fail", Some(true))]
#[tokio::test]
async fn a_stdio_tools_call_is_answered_under_the_agents_id_and_counted_once(
    #[case] tool: &str,
    #[case] is_error: Option<bool>,
) {
    let stdio = Stdio::start(&ALLOWED, None).await;

    let answer = stdio.call_tool("agent-id-7", tool).await;

    assert_eq!(answer["id"], "agent-id-7");
    assert_eq!(
        answer["result"]["isError"].as_bool().unwrap_or(false),
        is_error.unwrap()
    );
    assert_eq!(stdio.calls_received(), [tool]);
    assert_eq!(stdio.broker.usage(AGENT).tool_calls, 1);
    let event = stdio.last_mcp_event();
    assert_eq!(event.detail["is_error"].as_bool(), is_error);
    assert_eq!(event.detail["jsonrpc_id"], "agent-id-7");
    assert_eq!(
        event.detail["tools_fetched"], true,
        "the broker read the list first"
    );
}

#[tokio::test]
async fn max_tool_calls_stops_calls_to_a_stdio_server_before_they_reach_it() {
    let stdio = Stdio::start(&ALLOWED, Some(1)).await;
    stdio.call_tool(1, "search").await;

    let refused = stdio.call_tool(2, "search").await;

    assert_eq!(refused["error"]["code"], -32002);
    assert_eq!(denial(&refused)["reason"], "max_tool_calls_exhausted");
    assert_eq!(stdio.calls_received(), ["search"]);
    assert_eq!(stdio.broker.usage(AGENT).tool_calls, 1);
    assert_eq!(
        stdio.last_mcp_event().outcome(),
        Some(Outcome::DeniedBudget)
    );
}

#[tokio::test]
async fn arguments_its_schema_refuses_never_reach_the_stdio_server() {
    let stdio = Stdio::start(&ALLOWED, None).await;

    let answer = stdio
        .call(
            1,
            "tools/call",
            json!({"name": "search", "arguments": {"query": 5}}),
        )
        .await;

    assert_eq!(denial(&answer)["reason"], "mcp_arguments_invalid");
    assert!(stdio.calls_received().is_empty());
}

#[tokio::test]
async fn a_request_from_the_stdio_server_is_refused_by_the_broker_not_the_agent() {
    let stdio = Stdio::start(&ALLOWED, None).await;

    let answer = stdio.call_tool(1, "ask").await;

    let text = answer["result"]["content"][0]["text"].as_str().unwrap();
    let refusal: Value = serde_json::from_str(text).unwrap();
    assert_eq!(refusal["id"], "server-1");
    assert_eq!(refusal["error"]["code"], -32601);
}

#[tokio::test]
async fn a_stdio_server_has_its_own_variables() {
    let stdio = Stdio::start(&ALLOWED, None).await;
    let answer = stdio.call_tool(1, "env").await;
    assert_eq!(answer["result"]["content"][0]["text"], SECRET);
}

#[tokio::test]
async fn a_notification_reaches_the_stdio_server_and_is_accepted() {
    let stdio = Stdio::start(&ALLOWED, None).await;
    let notification = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});

    let (status, _) = stdio.post(MODERN, notification).await;

    assert_eq!(status, 202);
    wait_until("the server read the notification", || {
        stdio.received_methods() == ["notifications/initialized"]
    })
    .await;
}

#[tokio::test]
async fn a_legacy_client_initializes_a_stdio_server_without_a_session() {
    let stdio = Stdio::start(&ALLOWED, None).await;
    let initialize = json!({
        "jsonrpc": "2.0", "id": 0, "method": "initialize",
        "params": {"protocolVersion": LEGACY, "capabilities": {"sampling": {}}, "clientInfo": {"name": "c", "version": "1"}},
    });

    let (status, answer) = stdio.post(LEGACY, initialize).await;

    assert_eq!(status, 200);
    assert_eq!(
        answer.unwrap()["result"]["serverInfo"]["name"],
        "fake-stdio"
    );
    let sent = &received(&stdio.log)[0];
    assert_eq!(sent["method"], "initialize");
    assert!(
        sent["params"]["capabilities"].get("sampling").is_none(),
        "capabilities the broker does not relay are removed: {sent}"
    );
}

#[tokio::test]
async fn a_stdio_server_that_exits_fails_the_call_in_flight_and_every_call_after_it() {
    let stdio = Stdio::start(&ALLOWED, None).await;

    let crashed = stdio.call_tool(1, "crash").await;

    assert_eq!(crashed["error"]["code"], -32004);
    assert_eq!(denial(&crashed)["reason"], "mcp_upstream_failed");
    assert_eq!(
        stdio.broker.usage(AGENT).tool_calls,
        1,
        "it reached the server"
    );
    assert_eq!(
        stdio.last_mcp_event().outcome(),
        Some(Outcome::BackendFailed)
    );
    let process = stdio.process.clone();
    wait_until("the server exited", || process.has_exited()).await;
    assert_eq!(process.exited_status(), Some(CRASH_STATUS));

    let after = stdio.call(2, "tools/list", json!({})).await;

    assert_eq!(after["error"]["code"], -32004);
    assert!(
        after["error"]["message"]
            .as_str()
            .unwrap()
            .contains("has exited"),
        "{after}"
    );
    assert_eq!(stdio.broker.usage(AGENT).tool_calls, 1);
}
