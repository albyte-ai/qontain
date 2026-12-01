//! `/mcp/{server}`: an agent reaches an MCP server only through the broker,
//! sees and calls only its allowlisted tools, with arguments their schema
//! accepts and within `max_tool_calls`, never holds or sends the server's
//! credential, and every request is recorded as an MCP call that strict
//! replay answers offline. Both protocol eras are relayed as the agent
//! chose: the stateless 2026-07-28 revision, and 2025-11-25 with
//! broker-owned sessions.

mod common {
    pub mod budget_stores;
    pub mod logs;
    pub mod mcp_server;
    pub mod network;
    pub mod upstreams;
}

use common::budget_stores::{Refusal, RefusingBudgets};
use common::mcp_server::{Config, FakeMcp, REFUSED_VERSION, SERVER_REQUEST_ID};
use common::network::{
    AGENT, BrokerFiles, LOOPBACK_ANY_PORT, LOOPBACK_IP, RunningBroker, wait_until,
};
use common::upstreams::dropping_upstream;
use qontain::network::broker::{
    AgentPolicy, Credential, EgressBroker, McpServer, ReplayCache, ReplayMode, UNKNOWN_AGENT,
};
use qontain::spec::{Budget, BudgetAction, RecordMode};
use qontain::state::events::{Event, EventKind, EventLog, Outcome};
use qontain::state::usage::UsageStore;
use rstest::rstest;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

const SERVER: &str = "issues";
const MODERN: &str = "2026-07-28";
const LEGACY: &str = "2025-11-25";
const ALLOWED: [&str; 2] = ["search", "get_issue"];
/// What the fake server's sessions are called on its side.
const UPSTREAM_SESSION: &str = "upstream-session-1";
/// An address no test client sends from.
const OTHER_AGENT_IP: &str = "10.0.0.7";

fn server(fake: &FakeMcp, tools: &[&str]) -> McpServer {
    McpServer::new(SERVER, &fake.url(), true, tools).unwrap()
}

fn policy(servers: Vec<McpServer>, max_tool_calls: Option<u64>) -> AgentPolicy {
    AgentPolicy {
        agent_name: AGENT.into(),
        source_ips: vec![LOOPBACK_IP.into()],
        mcp: servers,
        budget: max_tool_calls.map(|max| Budget {
            max_tool_calls: Some(max),
            on_exceed: BudgetAction::Stop,
            ..Default::default()
        }),
        ..Default::default()
    }
}

async fn broker_for(fake: &FakeMcp, tools: &[&str]) -> RunningBroker {
    RunningBroker::start(vec![policy(vec![server(fake, tools)], None)], |b| b).await
}

/// An MCP client of one era, pointed at the broker's `/mcp/{server}`.
struct Client {
    url: String,
    version: &'static str,
    session: Option<String>,
    http: reqwest::Client,
}

impl Client {
    fn at(addr: SocketAddr, server: &str, version: &'static str) -> Self {
        Self {
            url: format!("http://{addr}/mcp/{server}"),
            version,
            session: None,
            http: reqwest::Client::new(),
        }
    }

    fn modern(broker: &RunningBroker) -> Self {
        Self::at(broker.addr, SERVER, MODERN)
    }

    fn legacy(broker: &RunningBroker) -> Self {
        Self::at(broker.addr, SERVER, LEGACY)
    }

    /// A request as this era's client writes it.
    fn request(&self, id: impl Into<Value>, method: &str, params: Value) -> Value {
        let mut request =
            json!({"jsonrpc": "2.0", "id": id.into(), "method": method, "params": params});
        if self.version == MODERN {
            request["params"]["_meta"] = json!({
                "io.modelcontextprotocol/protocolVersion": MODERN,
                "io.modelcontextprotocol/clientInfo": {"name": "test-client", "version": "1"},
            });
        }
        request
    }

    fn builder(&self, body: &Value, headers: &[(&str, &str)]) -> reqwest::RequestBuilder {
        let mut builder = self
            .http
            .post(&self.url)
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(body.to_string());
        if body["method"] != "initialize" {
            builder = builder.header("mcp-protocol-version", self.version);
        }
        if let Some(session) = &self.session {
            builder = builder.header("mcp-session-id", session);
        }
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder
    }

    async fn post(&self, body: &Value, headers: &[(&str, &str)]) -> reqwest::Response {
        self.builder(body, headers).send().await.unwrap()
    }

    /// The status, headers and body text of an answer.
    async fn exchange(&self, body: &Value, headers: &[(&str, &str)]) -> Answer {
        let response = self.post(body, headers).await;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let text = response.text().await.unwrap();
        Answer {
            status,
            headers,
            text,
        }
    }

    /// The JSON-RPC answer to a request, which must come with HTTP 200.
    async fn call(&self, id: impl Into<Value>, method: &str, params: Value) -> Value {
        let answer = self.exchange(&self.request(id, method, params), &[]).await;
        assert_eq!(answer.status, 200, "{}", answer.text);
        answer.message()
    }

    /// Open a legacy session: `initialize`, then `notifications/initialized`.
    async fn initialize(&mut self) -> Answer {
        let answer = self
            .exchange(
                &self.request(
                    0,
                    "initialize",
                    json!({
                        "protocolVersion": self.version,
                        "capabilities": {"sampling": {}, "roots": {"listChanged": true}, "elicitation": {}},
                        "clientInfo": {"name": "test-client", "version": "1"},
                    }),
                ),
                &[],
            )
            .await;
        assert_eq!(answer.status, 200, "{}", answer.text);
        self.session = answer.header("mcp-session-id").map(String::from);
        let initialized = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        assert_eq!(self.exchange(&initialized, &[]).await.status, 202);
        answer
    }
}

struct Answer {
    status: u16,
    headers: reqwest::header::HeaderMap,
    text: String,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|v| v.to_str().unwrap())
    }

    fn is_stream(&self) -> bool {
        self.header("content-type") == Some("text/event-stream")
    }

    /// Each message of an event stream, in order.
    fn events(&self) -> Vec<Value> {
        self.text
            .split("\n\n")
            .filter_map(|event| {
                let data: Vec<&str> = event
                    .lines()
                    .filter_map(|l| l.strip_prefix("data: "))
                    .collect();
                (!data.is_empty()).then(|| serde_json::from_str(&data.join("\n")).unwrap())
            })
            .collect()
    }

    /// The JSON body, or the last message of an event stream.
    fn message(&self) -> Value {
        if self.is_stream() {
            return self.events().pop().expect("a final message");
        }
        serde_json::from_str(&self.text).unwrap()
    }
}

fn mcp_events(events: &[Event]) -> Vec<&Event> {
    events.iter().filter(|e| e.kind == EventKind::Mcp).collect()
}

fn last_mcp(broker: &RunningBroker) -> Event {
    broker
        .events()
        .into_iter()
        .rfind(|e| e.kind == EventKind::Mcp)
        .expect("an mcp event")
}

fn args(query: &str) -> Value {
    json!({"query": query})
}

fn call_params(tool: &str) -> Value {
    json!({"name": tool, "arguments": args("rust")})
}

/// The `data.qontain` of a refusal.
fn denial(answer: &Value) -> &Value {
    &answer["error"]["data"]["qontain"]
}

async fn metrics(broker: &RunningBroker) -> String {
    reqwest::get(broker.url("/metrics"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap()
}

#[rstest]
#[case::one_json_page_per_tool(false, 1, 4)]
#[case::streamed_pages_of_two(true, 2, 2)]
#[case::one_page(false, 0, 1)]
#[tokio::test]
async fn an_unlisted_tool_is_absent_from_every_tools_list_page(
    #[case] stream: bool,
    #[case] page_size: usize,
    #[case] pages: usize,
) {
    let fake = FakeMcp::start(Config {
        stream,
        page_size,
        ..Config::with_tools(&["search", "delete_repository", "get_issue", "admin"])
    })
    .await;
    let broker = broker_for(&fake, &ALLOWED).await;
    let client = Client::modern(&broker);

    let mut listed = Vec::new();
    let mut cursor: Option<String> = None;
    let mut seen_pages = 0;
    loop {
        let params = cursor.take().map_or(json!({}), |c| json!({"cursor": c}));
        let answer = client.call(seen_pages, "tools/list", params).await;
        seen_pages += 1;
        assert_eq!(answer["id"], seen_pages - 1);
        let tools = answer["result"]["tools"].as_array().unwrap();
        listed.extend(
            tools
                .iter()
                .map(|t| t["name"].as_str().unwrap().to_string()),
        );
        match answer["result"]["nextCursor"].as_str() {
            Some(next) => cursor = Some(next.into()),
            None => break,
        }
    }

    assert_eq!(listed, ALLOWED);
    assert_eq!(seen_pages, pages);
    assert_eq!(fake.calls("tools/list").len(), pages);
    let events = broker.events();
    let lists = mcp_events(&events);
    assert_eq!(lists.len(), pages);
    let mut filtered = Vec::new();
    for event in &lists {
        assert_eq!(event.outcome(), Some(Outcome::Ok));
        assert_eq!(event.detail["method"], "tools/list");
        assert_eq!(event.detail["server"], SERVER);
        assert_eq!(event.detail["url_host"], "127.0.0.1");
        for removed in event.detail["filtered"].as_array().unwrap() {
            assert_eq!(removed["why"], "not_allowed");
            filtered.push(removed["name"].as_str().unwrap().to_string());
        }
    }
    assert_eq!(filtered, ["delete_repository", "admin"]);
    assert!(
        metrics(&broker)
            .await
            .contains("qontain_mcp_tools_filtered_total 2")
    );
}

#[tokio::test]
async fn a_call_to_an_unlisted_tool_never_reaches_the_server() {
    let fake = FakeMcp::start(Config::with_tools(&["search", "delete_repository"])).await;
    let broker = broker_for(&fake, &ALLOWED).await;

    let answer = Client::modern(&broker)
        .call(7, "tools/call", call_params("delete_repository"))
        .await;

    assert_eq!(answer["id"], 7);
    assert_eq!(answer["error"]["code"], -32602);
    assert_eq!(
        answer["error"]["message"],
        "Unknown tool: delete_repository"
    );
    assert_eq!(
        *denial(&answer),
        json!({
            "type": "qontain_egress_denied",
            "reason": "mcp_tool_not_allowed",
            "status": 403,
            "server": SERVER,
            "name": "delete_repository",
        })
    );
    assert!(fake.received().is_empty(), "{:?}", fake.received());
    assert_eq!(broker.usage(AGENT).tool_calls, 0);
    let event = last_mcp(&broker);
    assert_eq!(event.outcome(), Some(Outcome::DeniedNotAllowed));
    assert_eq!(event.detail["reason"], "mcp_tool_not_allowed");
    assert_eq!(event.detail["name"], "delete_repository");
    assert_eq!(event.detail["jsonrpc_id"], 7);
    assert_eq!(event.detail["protocol_version"], MODERN);
}

#[tokio::test]
async fn the_agents_authorization_header_never_reaches_the_server() {
    const HELD: &str = "held-secret-value";
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let held = Credential::new("127.0.0.1", "authorization", &format!("Bearer {HELD}")).unwrap();
    let broker = RunningBroker::start(
        vec![policy(
            vec![server(&fake, &["search"]).with_credential(held)],
            None,
        )],
        |b| b,
    )
    .await;
    let client = Client::modern(&broker);
    let agent_headers = [
        ("authorization", "Bearer agent-key"),
        ("x-api-key", "agent-key"),
        ("cookie", "session=agent"),
        ("referer", "http://agent.example/"),
        ("proxy-authorization", "Basic YWdlbnQ="),
        ("x-qontain-token", "broker-token"),
        ("x-agent-header", "1"),
    ];
    let request = client.request(
        1,
        "tools/call",
        json!({"name": "search", "arguments": args(HELD)}),
    );

    let answer = client.exchange(&request, &agent_headers).await;

    assert_eq!(answer.status, 200, "{}", answer.text);
    let received = fake.received();
    assert_eq!(
        received.len(),
        2,
        "the broker's own tools/list, then the call"
    );
    for request in &received {
        assert_eq!(
            request.header("authorization"),
            Some(format!("Bearer {HELD}").as_str())
        );
        for (name, _) in &agent_headers[1..] {
            assert_eq!(request.header(name), None, "{name} reached the server");
        }
    }
    let event = last_mcp(&broker);
    assert_eq!(event.detail["credential_injected"], true);
    for field in ["request_body", "response_body"] {
        let recorded = event.detail[field].as_str().unwrap();
        assert!(!recorded.contains(HELD), "{field}: {recorded}");
        assert!(recorded.contains("<redacted>"), "{field}: {recorded}");
    }
}

#[rstest]
#[case::a_result("search", "complete", Some(false))]
#[case::is_error_true("flaky", "complete", Some(true))]
#[case::a_json_rpc_error("rpc_error", "error", None)]
#[tokio::test]
async fn a_tools_call_commits_one_call_even_when_the_result_is_an_error(
    #[case] tool: &str,
    #[case] result_type: &str,
    #[case] is_error: Option<bool>,
) {
    let fake = FakeMcp::start(Config::with_tools(&[tool])).await;
    let broker = broker_for(&fake, &[tool]).await;

    let answer = Client::modern(&broker)
        .call("call-1", "tools/call", call_params(tool))
        .await;

    assert_eq!(answer["id"], "call-1");
    assert_eq!(fake.calls("tools/call").len(), 1);
    assert_eq!(broker.usage(AGENT).tool_calls, 1);
    let event = last_mcp(&broker);
    assert_eq!(event.outcome(), Some(Outcome::Ok));
    assert_eq!(event.detail["result_type"], result_type);
    assert_eq!(
        event.detail.get("is_error").and_then(Value::as_bool),
        is_error
    );
    assert_eq!(event.detail["tool_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(
        serde_json::from_str::<Value>(event.detail["response_body"].as_str().unwrap()).unwrap(),
        answer
    );
}

#[tokio::test]
async fn a_sampling_request_from_the_server_is_answered_by_the_broker() {
    let fake = FakeMcp::start(Config {
        session: Some(UPSTREAM_SESSION.into()),
        ..Config::with_tools(&["sampler"])
    })
    .await;
    let broker = broker_for(&fake, &["sampler"]).await;
    let mut client = Client::legacy(&broker);
    client.initialize().await;

    let answer = client
        .exchange(
            &client.request(2, "tools/call", call_params("sampler")),
            &[],
        )
        .await;

    assert!(answer.is_stream(), "{}", answer.text);
    assert!(
        !answer.text.contains("sampling/createMessage"),
        "{}",
        answer.text
    );
    let events = answer.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["id"], 2);
    assert_eq!(
        events[0]["result"]["content"][0]["text"],
        "answered with -32601"
    );
    let answers: Vec<_> = fake
        .received()
        .into_iter()
        .filter(|r| r.body["id"] == SERVER_REQUEST_ID && r.rpc_method().is_none())
        .collect();
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].header("mcp-session-id"), Some(UPSTREAM_SESSION));
    assert_eq!(broker.usage(AGENT).tool_calls, 1);
    let event = last_mcp(&broker);
    assert_eq!(event.outcome(), Some(Outcome::DeniedNotAllowed));
    assert_eq!(event.detail["reason"], "mcp_server_request_denied");
    assert_eq!(
        event.detail["server_requests"],
        json!(["sampling/createMessage"])
    );
}

/// A broker the test keeps, to change its registrations while it serves.
async fn kept_broker(
    files: &BrokerFiles,
    policies: Vec<AgentPolicy>,
) -> (Arc<EgressBroker>, SocketAddr) {
    let broker = Arc::new(files.broker().await);
    for policy in policies {
        broker.try_register(policy).await.unwrap();
    }
    let (addr, bound) = broker.bind(LOOPBACK_ANY_PORT).await.unwrap();
    tokio::spawn(bound.serve());
    (broker, addr)
}

#[tokio::test]
async fn a_session_id_used_by_another_agent_gets_404() {
    let fake = FakeMcp::start(Config {
        session: Some(UPSTREAM_SESSION.into()),
        ..Config::with_tools(&["search"])
    })
    .await;
    let files = BrokerFiles::new();
    let wiki = McpServer::new("wiki", &fake.url(), true, &["search"]).unwrap();
    let (broker, addr) = kept_broker(
        &files,
        vec![policy(vec![server(&fake, &["search"]), wiki], None)],
    )
    .await;
    let mut owner = Client::at(addr, SERVER, LEGACY);
    owner.initialize().await;
    let session = owner.session.clone().expect("a session");
    let reached = fake.received().len();
    let ping = owner.request(1, "ping", json!({}));

    let mut other_server = Client::at(addr, "wiki", LEGACY);
    other_server.session = Some(session.clone());
    let on_another_server = other_server.exchange(&ping, &[]).await;
    broker.unregister(AGENT).await;
    let mut intruder = policy(vec![server(&fake, &["search"])], None);
    intruder.agent_name = "intruder".into();
    broker.try_register(intruder).await.unwrap();
    let by_another_agent = owner.exchange(&ping, &[]).await;

    for refused in [&on_another_server, &by_another_agent] {
        assert_eq!(refused.status, 404, "{}", refused.text);
        assert!(
            refused.text.contains("mcp_session_not_found"),
            "{}",
            refused.text
        );
    }
    assert_eq!(
        fake.received().len(),
        reached,
        "a refused session reached the server"
    );
    let events = files.events();
    let refusals: Vec<&str> = mcp_events(&events)
        .iter()
        .filter(|e| e.detail["reason"] == "mcp_session_not_found")
        .map(|e| e.agent.as_str())
        .collect();
    assert_eq!(refusals, [AGENT, "intruder"]);
}

#[tokio::test]
async fn strict_replay_answers_a_call_whose_jsonrpc_id_changed() {
    let fake = FakeMcp::start(Config {
        session: Some(UPSTREAM_SESSION.into()),
        ..Config::with_tools(&["search", "chatty"])
    })
    .await;
    let live = broker_for(&fake, &["search", "chatty"]).await;
    let mut client = Client::legacy(&live);
    let opened = client.initialize().await.message();
    let listed = client.call(1, "tools/list", json!({})).await;
    let called = client.call(2, "tools/call", call_params("search")).await;
    let streamed = client
        .exchange(&client.request(3, "tools/call", call_params("chatty")), &[])
        .await;
    let reached = fake.received().len();
    let live_session = client.session.clone();

    let cache = ReplayCache::from_events(&live.events(), ReplayMode::Strict);
    let replay = RunningBroker::start(
        vec![policy(vec![server(&fake, &["search", "chatty"])], None)],
        |b| b.with_replay(cache),
    )
    .await;
    let mut again = Client::legacy(&replay);
    let reopened = again.initialize().await;
    let relisted = again.call("b", "tools/list", json!({})).await;
    let diverged = again
        .call(
            "e",
            "tools/call",
            json!({"name": "search", "arguments": args("other")}),
        )
        .await;
    let recalled = again.call("c", "tools/call", call_params("search")).await;
    let restreamed = again
        .exchange(
            &again.request("d", "tools/call", call_params("chatty")),
            &[],
        )
        .await;

    assert_eq!(fake.received().len(), reached, "replay reached the server");
    let with_id = |mut answer: Value, id: Value| {
        answer["id"] = id;
        answer
    };
    assert_eq!(reopened.message(), with_id(opened, json!(0)));
    assert_eq!(reopened.header("x-qontain-replay"), Some("1"));
    let replay_session = again.session.clone().expect("a fresh session");
    assert!(replay_session.starts_with("qms-"));
    assert_ne!(Some(replay_session), live_session);
    assert_eq!(relisted, with_id(listed, json!("b")));
    assert_eq!(recalled, with_id(called, json!("c")));
    assert!(restreamed.is_stream());
    let expected: Vec<Value> = streamed
        .events()
        .into_iter()
        .map(|m| {
            if m.get("id").is_some() {
                with_id(m, json!("d"))
            } else {
                m
            }
        })
        .collect();
    assert_eq!(restreamed.events(), expected);
    assert_eq!(diverged["error"]["code"], -32006);
    assert_eq!(denial(&diverged)["reason"], "replay_divergence");
    assert_eq!(denial(&diverged)["status"], 409);
    assert_eq!(denial(&diverged)["differed"], "request_body");
    let divergence = replay
        .events()
        .into_iter()
        .find(|e| e.kind == EventKind::ReplayDivergence)
        .expect("a divergence event");
    assert_eq!(divergence.detail["surface"], "mcp");
    assert_eq!(divergence.detail["mcp_method"], "tools/call");
    assert_eq!(divergence.detail["name"], "search");
    assert_eq!(replay.usage(AGENT).tool_calls, 0);
}

#[tokio::test]
async fn loose_replay_says_when_the_recording_is_used_up() {
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let live = broker_for(&fake, &["search"]).await;
    Client::modern(&live).call(1, "ping", json!({})).await;

    let cache = ReplayCache::from_events(&live.events(), ReplayMode::Loose);
    let replay = RunningBroker::start(vec![policy(vec![server(&fake, &["search"])], None)], |b| {
        b.with_replay(cache)
    })
    .await;
    let client = Client::modern(&replay);
    let first = client.call(2, "ping", json!({"other": true})).await;
    let second = client.call(3, "ping", json!({})).await;
    let notified = client
        .exchange(
            &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            &[],
        )
        .await;

    assert_eq!(first, json!({"jsonrpc": "2.0", "id": 2, "result": {}}));
    assert_eq!(denial(&second)["reason"], "replay_exhausted");
    assert_eq!(denial(&second)["status"], 410);
    assert_eq!(notified.status, 202);
    assert_eq!(fake.calls("ping").len(), 1);
}

#[rstest]
#[case::a_cut_recording(json!({"response_truncated": true}), "truncated")]
#[case::a_server_request(json!({"server_requests": ["roots/list"]}), "server_request")]
#[tokio::test]
async fn a_recording_replay_cannot_play_back_diverges_by_name(
    #[case] recorded: Value,
    #[case] differed: &str,
) {
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let live = broker_for(&fake, &["search"]).await;
    Client::modern(&live).call(1, "ping", json!({})).await;
    let mut events = live.events();
    let event = events
        .iter_mut()
        .find(|e| e.kind == EventKind::Mcp)
        .unwrap();
    for (key, value) in recorded.as_object().unwrap() {
        event.detail[key] = value.clone();
    }

    let cache = ReplayCache::from_events(&events, ReplayMode::Strict);
    let replay = RunningBroker::start(vec![policy(vec![server(&fake, &["search"])], None)], |b| {
        b.with_replay(cache)
    })
    .await;
    let answer = Client::modern(&replay).call(2, "ping", json!({})).await;

    assert_eq!(denial(&answer)["differed"], differed);
}

#[rstest]
#[case::not_json_rpc("not json", Some("replay_divergence"))]
#[case::an_input_request(
    r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required","inputRequests":{}}}"#,
    Some("mcp_server_request_denied")
)]
#[case::a_json_rpc_error(
    r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"no"}}"#,
    None
)]
#[tokio::test]
async fn a_recorded_answer_is_checked_again_before_it_is_replayed(
    #[case] recorded: &str,
    #[case] refused: Option<&str>,
) {
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let live = broker_for(&fake, &["search"]).await;
    Client::modern(&live).call(1, "ping", json!({})).await;
    let mut events = live.events();
    let event = events
        .iter_mut()
        .find(|e| e.kind == EventKind::Mcp)
        .unwrap();
    event.detail["response_body"] = recorded.into();

    let cache = ReplayCache::from_events(&events, ReplayMode::Strict);
    let replay = RunningBroker::start(vec![policy(vec![server(&fake, &["search"])], None)], |b| {
        b.with_replay(cache)
    })
    .await;
    let answer = Client::modern(&replay).call(2, "ping", json!({})).await;

    assert_eq!(answer["id"], 2);
    match refused {
        Some(reason) => assert_eq!(denial(&answer)["reason"], reason),
        None => assert_eq!(answer["error"]["code"], -32000),
    }
}

#[tokio::test]
async fn replay_answers_a_call_whose_tool_list_the_agent_kept_from_before() {
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let live = broker_for(&fake, &["search"]).await;
    let called = Client::modern(&live)
        .call(1, "tools/call", call_params("search"))
        .await;

    let cache = ReplayCache::from_events(&live.events(), ReplayMode::Strict);
    let replay = RunningBroker::start(vec![policy(vec![server(&fake, &["search"])], None)], |b| {
        b.with_replay(cache)
    })
    .await;
    let recalled = Client::modern(&replay)
        .call(1, "tools/call", call_params("search"))
        .await;

    assert_eq!(recalled, called);
}

/// Page through `tools/list` as an agent does.
async fn list_every_page(client: &Client) {
    let mut cursor: Option<String> = None;
    for page in 0.. {
        let params = cursor.take().map_or(json!({}), |c| json!({"cursor": c}));
        let answer = client.call(page, "tools/list", params).await;
        match answer["result"]["nextCursor"].as_str() {
            Some(next) => cursor = Some(next.into()),
            None => break,
        }
    }
}

#[tokio::test]
async fn replay_still_checks_arguments_against_the_replayed_tool_list() {
    let fake = FakeMcp::start(Config {
        page_size: 1,
        ..Config::with_tools(&["search", "admin", "get_issue"])
    })
    .await;
    let live = broker_for(&fake, &ALLOWED).await;
    list_every_page(&Client::modern(&live)).await;

    let cache = ReplayCache::from_events(&live.events(), ReplayMode::Loose);
    let replay = RunningBroker::start(vec![policy(vec![server(&fake, &ALLOWED)], None)], |b| {
        b.with_replay(cache)
    })
    .await;
    let client = Client::modern(&replay);
    list_every_page(&client).await;
    let answer = client
        .call(
            3,
            "tools/call",
            json!({"name": "search", "arguments": {"query": 5}}),
        )
        .await;

    assert_eq!(denial(&answer)["reason"], "mcp_arguments_invalid");
}

#[tokio::test]
async fn a_replayed_session_is_ended_without_reaching_the_server() {
    let fake = FakeMcp::start(Config {
        session: Some(UPSTREAM_SESSION.into()),
        ..Config::with_tools(&["search"])
    })
    .await;
    let live = broker_for(&fake, &["search"]).await;
    Client::legacy(&live).initialize().await;
    let reached = fake.received().len();

    let cache = ReplayCache::from_events(&live.events(), ReplayMode::Strict);
    let replay = RunningBroker::start(vec![policy(vec![server(&fake, &["search"])], None)], |b| {
        b.with_replay(cache)
    })
    .await;
    let mut client = Client::legacy(&replay);
    client.initialize().await;
    let deleted = client
        .http
        .delete(&client.url)
        .header("mcp-session-id", client.session.clone().unwrap())
        .send()
        .await
        .unwrap();

    assert_eq!(deleted.status(), 204);
    assert_eq!(fake.received().len(), reached);
    let reused = client
        .exchange(&client.request(1, "ping", json!({})), &[])
        .await;
    assert_eq!(reused.status, 404);
}

#[tokio::test]
async fn max_tool_calls_counts_tool_calls_and_nothing_else() {
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let broker = RunningBroker::start(
        vec![policy(vec![server(&fake, &["search"])], Some(1))],
        |b| b,
    )
    .await;
    let client = Client::modern(&broker);

    client.call(1, "tools/list", json!({})).await;
    client.call(2, "tools/list", json!({})).await;
    client.call(3, "ping", json!({})).await;
    let allowed = client.call(4, "tools/call", call_params("search")).await;
    let refused = client.call(5, "tools/call", call_params("search")).await;

    assert!(allowed.get("result").is_some(), "{allowed}");
    assert_eq!(refused["error"]["code"], -32002);
    assert_eq!(denial(&refused)["reason"], "max_tool_calls_exhausted");
    assert_eq!(denial(&refused)["status"], 429);
    assert_eq!(fake.calls("tools/call").len(), 1);
    assert_eq!(broker.usage(AGENT).tool_calls, 1);
    assert_eq!(last_mcp(&broker).outcome(), Some(Outcome::DeniedBudget));
}

#[rstest]
#[case::lease_expired(Refusal::Unavailable, Some((-32003, "budget_store_unavailable", 503)))]
#[case::ceiling_reached(Refusal::CeilingReached, Some((-32002, "max_tool_calls_exhausted", 429)))]
#[case::store_fails(Refusal::Fails, None)]
#[tokio::test]
async fn a_budget_store_that_admits_nothing_refuses_the_call_before_the_server(
    #[case] refusal: Refusal,
    #[case] expected: Option<(i64, &str, u16)>,
) {
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let budgets = RefusingBudgets::new(refusal);
    let store = budgets.clone();
    let broker = RunningBroker::start(
        vec![policy(vec![server(&fake, &["search"])], Some(5))],
        |b| b.with_budget_store(store),
    )
    .await;
    let client = Client::modern(&broker);

    let answer = client
        .exchange(&client.request(1, "tools/call", call_params("search")), &[])
        .await;

    match expected {
        Some((code, reason, status)) => {
            assert_eq!(answer.status, 200);
            let message = answer.message();
            assert_eq!(message["error"]["code"], code);
            assert_eq!(denial(&message)["reason"], reason);
            assert_eq!(denial(&message)["status"], status);
        }
        None => assert_eq!(answer.status, 500, "{}", answer.text),
    }
    assert!(budgets.asked() >= 1);
    assert!(fake.calls("tools/call").is_empty());
}

#[tokio::test]
async fn a_call_that_never_reaches_the_server_gives_its_reservation_back() {
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let files = BrokerFiles::new();
    let (broker, addr) = kept_broker(
        &files,
        vec![policy(vec![server(&fake, &["search"])], Some(5))],
    )
    .await;
    let client = Client::at(addr, SERVER, MODERN);
    client.call(1, "tools/list", json!({})).await;
    let gone = format!("http://127.0.0.1:{}/mcp", dropping_upstream().await.port());
    let unreachable = McpServer::new(SERVER, &gone, true, &["search"]).unwrap();
    broker
        .try_register(policy(vec![unreachable], Some(5)))
        .await
        .unwrap();

    let answer = client.call(2, "tools/call", call_params("search")).await;

    assert_eq!(answer["error"]["code"], -32004);
    assert_eq!(denial(&answer)["reason"], "mcp_upstream_failed");
    assert_eq!(denial(&answer)["status"], 502);
    assert_eq!(files.usage(AGENT).tool_calls, 0);
    let events = files.events();
    assert_eq!(
        mcp_events(&events).last().unwrap().outcome(),
        Some(Outcome::BackendFailed)
    );
}

#[rstest]
#[case::missing_required(json!({"name": "search", "arguments": {}}), "required")]
#[case::no_arguments_at_all(json!({"name": "search"}), "required")]
#[case::wrong_type(json!({"name": "search", "arguments": {"query": 5}}), "expected type")]
#[case::undeclared_field(json!({"name": "search", "arguments": {"query": "q", "rm": "-rf"}}), "rm")]
#[case::not_an_object(json!({"name": "search", "arguments": ["q"]}), "must be an object")]
#[tokio::test]
async fn arguments_the_tools_schema_refuses_never_reach_the_server(
    #[case] params: Value,
    #[case] says: &str,
) {
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let broker = broker_for(&fake, &["search"]).await;

    let answer = Client::modern(&broker).call(1, "tools/call", params).await;

    assert_eq!(answer["error"]["code"], -32602);
    assert!(
        answer["error"]["message"].as_str().unwrap().contains(says),
        "{answer}"
    );
    assert_eq!(denial(&answer)["reason"], "mcp_arguments_invalid");
    assert_eq!(denial(&answer)["status"], 422);
    assert!(fake.calls("tools/call").is_empty());
    assert_eq!(broker.usage(AGENT).tool_calls, 0);
    assert_eq!(last_mcp(&broker).outcome(), Some(Outcome::RejectedSchema));
}

#[rstest]
#[case::on_the_last_page(["admin", "search"])]
#[case::on_the_first_page(["search", "admin"])]
#[tokio::test]
async fn a_call_without_a_known_tool_list_makes_the_broker_read_it_first(#[case] tools: [&str; 2]) {
    let fake = FakeMcp::start(Config {
        page_size: 1,
        ..Config::with_tools(&tools)
    })
    .await;
    let broker = broker_for(&fake, &["search"]).await;

    let answer = Client::modern(&broker)
        .call(1, "tools/call", call_params("search"))
        .await;

    assert!(answer.get("result").is_some(), "{answer}");
    let methods: Vec<String> = fake
        .received()
        .iter()
        .map(|r| format!("{} {}", r.rpc_method().unwrap(), r.body["id"]))
        .collect();
    assert_eq!(
        methods,
        [
            "tools/list \"qontain-tools-list-0\"",
            "tools/list \"qontain-tools-list-1\"",
            "tools/call 1"
        ]
    );
    let event = last_mcp(&broker);
    assert_eq!(event.detail["tools_fetched"], true);
}

#[tokio::test]
async fn an_allowlisted_tool_the_server_does_not_list_is_unknown() {
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let broker = broker_for(&fake, &["search", "ghost"]).await;

    let answer = Client::modern(&broker)
        .call(1, "tools/call", call_params("ghost"))
        .await;

    assert_eq!(answer["error"]["code"], -32602);
    assert!(
        answer["error"]["message"]
            .as_str()
            .unwrap()
            .contains("does not list it")
    );
    assert!(fake.calls("tools/call").is_empty());
}

#[rstest]
#[case::json(false)]
#[case::streamed(true)]
#[tokio::test]
async fn an_input_request_from_the_server_is_refused_and_its_call_counted(#[case] stream: bool) {
    let fake = FakeMcp::start(Config {
        stream,
        ..Config::with_tools(&["needs_input"])
    })
    .await;
    let broker = broker_for(&fake, &["needs_input"]).await;

    let answer = Client::modern(&broker)
        .call(1, "tools/call", call_params("needs_input"))
        .await;

    assert_eq!(answer["id"], 1);
    assert_eq!(answer["error"]["code"], -32001);
    assert_eq!(denial(&answer)["reason"], "mcp_server_request_denied");
    assert_eq!(denial(&answer)["status"], 403);
    assert_eq!(broker.usage(AGENT).tool_calls, 1);
    assert_eq!(last_mcp(&broker).outcome(), Some(Outcome::DeniedNotAllowed));
}

#[rstest]
#[case::not_json("{not json", -32700)]
#[case::a_batch(r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#, -32600)]
#[case::a_response(r#"{"jsonrpc":"2.0","id":1,"result":{}}"#, -32600)]
#[case::no_method(r#"{"jsonrpc":"2.0"}"#, -32600)]
#[tokio::test]
async fn a_body_that_is_not_one_json_rpc_message_gets_400(#[case] body: &str, #[case] code: i64) {
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let broker = broker_for(&fake, &["search"]).await;

    let response = reqwest::Client::new()
        .post(broker.url(&format!("/mcp/{SERVER}")))
        .header("mcp-protocol-version", MODERN)
        .body(body.to_string())
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 400);
    let answer: Value = response.json().await.unwrap();
    assert_eq!(answer["id"], Value::Null);
    assert_eq!(answer["error"]["code"], code);
    assert!(fake.received().is_empty());
    assert_eq!(last_mcp(&broker).outcome(), Some(Outcome::RejectedNotJson));
}

#[rstest]
#[case::method(&[("mcp-method", "tools/list")], None)]
#[case::name(&[("mcp-name", "delete_repository")], None)]
#[case::meta_version(&[], Some(LEGACY))]
#[case::unknown_parameter(&[("mcp-param-target", "prod")], None)]
#[tokio::test]
async fn headers_that_say_something_the_body_does_not_get_400(
    #[case] headers: &[(&str, &str)],
    #[case] meta_version: Option<&str>,
) {
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let broker = broker_for(&fake, &["search"]).await;
    let client = Client::modern(&broker);
    let mut request = client.request(1, "tools/call", call_params("search"));
    if let Some(version) = meta_version {
        request["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] = version.into();
    }

    let answer = client.exchange(&request, headers).await;

    assert_eq!(answer.status, 400, "{}", answer.text);
    assert_eq!(answer.message()["error"]["code"], -32020);
    assert!(fake.calls("tools/call").is_empty());
    assert_eq!(
        last_mcp(&broker).outcome(),
        Some(Outcome::RejectedHeaderMismatch)
    );
}

#[tokio::test]
async fn a_parameter_header_is_sent_as_the_arguments_say() {
    let mut tool = common::mcp_server::tool("search");
    tool["inputSchema"]["properties"]["query"]["x-mcp-header"] = "Query".into();
    let fake = FakeMcp::start(Config {
        tools: vec![tool],
        ..Config::with_tools(&[])
    })
    .await;
    let broker = broker_for(&fake, &["search"]).await;
    let client = Client::modern(&broker);
    let request = client.request(1, "tools/call", call_params("search"));

    let answer = client
        .exchange(
            &request,
            &[("mcp-name", "search"), ("mcp-method", "tools/call")],
        )
        .await;

    assert_eq!(answer.status, 200, "{}", answer.text);
    let call = &fake.calls("tools/call")[0];
    assert_eq!(call.header("mcp-param-query"), Some("rust"));
    assert_eq!(call.header("mcp-name"), Some("search"));
    assert_eq!(call.header("mcp-method"), Some("tools/call"));
    assert_eq!(call.header("mcp-protocol-version"), Some(MODERN));
}

#[rstest]
#[case::no_header(None, "ping")]
#[case::an_older_revision(Some("2025-03-26"), "ping")]
#[case::initialize_with_the_modern_revision(None, "initialize")]
#[tokio::test]
async fn a_protocol_version_the_broker_does_not_relay_gets_400_listing_those_it_does(
    #[case] version: Option<&str>,
    #[case] method: &str,
) {
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let broker = broker_for(&fake, &["search"]).await;
    let request =
        json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": {"protocolVersion": MODERN}});
    let mut builder = reqwest::Client::new()
        .post(broker.url(&format!("/mcp/{SERVER}")))
        .body(request.to_string());
    if let Some(version) = version {
        builder = builder.header("mcp-protocol-version", version);
    }

    let response = builder.send().await.unwrap();

    assert_eq!(response.status(), 400);
    let answer: Value = response.json().await.unwrap();
    assert_eq!(answer["error"]["code"], -32022);
    assert_eq!(
        denial(&answer)["supported"],
        json!(["2025-06-18", "2025-11-25", "2026-07-28"])
    );
    assert!(fake.received().is_empty());
}

#[rstest]
#[case("resources/list")]
#[case("resources/read")]
#[case("resources/templates/list")]
#[case("prompts/list")]
#[case("prompts/get")]
#[case("completion/complete")]
#[case("subscriptions/listen")]
#[case("sampling/createMessage")]
#[case("tools/delete")]
#[tokio::test]
async fn a_method_outside_the_table_is_refused_as_not_found(#[case] method: &str) {
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let broker = broker_for(&fake, &["search"]).await;

    let answer = Client::modern(&broker)
        .call(
            1,
            method,
            json!({"uri": "issues://open/1", "name": "triage"}),
        )
        .await;

    assert_eq!(answer["error"]["code"], -32601);
    assert_eq!(denial(&answer)["reason"], "mcp_method_not_allowed");
    assert_eq!(denial(&answer)["status"], 403);
    assert!(fake.received().is_empty());
}

#[rstest]
#[case::initialized("notifications/initialized", 202)]
#[case::roots_changed("notifications/roots/list_changed", 400)]
#[tokio::test]
async fn an_agent_notification_is_forwarded_only_if_the_broker_relays_it(
    #[case] method: &str,
    #[case] status: u16,
) {
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let broker = broker_for(&fake, &["search"]).await;
    let client = Client::modern(&broker);

    let answer = client
        .exchange(&json!({"jsonrpc": "2.0", "method": method}), &[])
        .await;

    assert_eq!(answer.status, status, "{}", answer.text);
    assert_eq!(fake.calls(method).len(), usize::from(status == 202));
}

/// How a request is refused before it is read as MCP.
#[derive(Debug, Clone, Copy)]
enum Before {
    UnknownSource,
    ServerNotGranted,
    Origin,
    Get,
    DeleteWithoutSession,
    DeleteUnknownSession,
    UnknownSession,
}

#[rstest]
#[case(Before::UnknownSource, 403, "unknown source")]
#[case(Before::ServerNotGranted, 403, "mcp_server_not_allowed")]
#[case(Before::Origin, 403, "mcp_origin_refused")]
#[case(Before::Get, 405, "mcp_http_method_not_allowed")]
#[case(Before::DeleteWithoutSession, 405, "mcp_http_method_not_allowed")]
#[case(Before::DeleteUnknownSession, 404, "mcp_session_not_found")]
#[case(Before::UnknownSession, 404, "mcp_session_not_found")]
#[tokio::test]
async fn a_request_refused_before_it_is_read_as_mcp_keeps_the_http_denial(
    #[case] before: Before,
    #[case] status: u16,
    #[case] says: &str,
) {
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let mut granted = policy(vec![server(&fake, &["search"])], None);
    if matches!(before, Before::UnknownSource) {
        granted.source_ips = vec![OTHER_AGENT_IP.into()];
    }
    let broker = RunningBroker::start(vec![granted], |b| b).await;
    let path = match before {
        Before::ServerNotGranted => "/mcp/wiki".to_string(),
        _ => format!("/mcp/{SERVER}"),
    };
    let http = reqwest::Client::new();
    let url = broker.url(&path);
    let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}).to_string();
    let request = match before {
        Before::Get => http.get(&url),
        Before::DeleteWithoutSession => http.delete(&url),
        Before::DeleteUnknownSession => http.delete(&url).header("mcp-session-id", "qms-forged"),
        Before::Origin => http
            .post(&url)
            .header("origin", "http://evil.example")
            .body(ping),
        Before::UnknownSession => http
            .post(&url)
            .header("mcp-session-id", "qms-forged")
            .body(ping),
        _ => http.post(&url).body(ping),
    };

    let response = request
        .header("mcp-protocol-version", MODERN)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), status);
    if matches!(before, Before::Get) {
        assert_eq!(response.headers()["allow"], "POST, DELETE");
    }
    let body = response.text().await.unwrap();
    assert!(body.contains(says), "{body}");
    assert!(body.contains("qontain_egress_denied"), "{body}");
    assert!(fake.received().is_empty());
    let event = last_mcp(&broker);
    match before {
        Before::UnknownSource => {
            assert_eq!(event.agent, UNKNOWN_AGENT);
            assert_eq!(event.outcome(), Some(Outcome::DeniedUnknownSource));
        }
        _ => {
            assert_eq!(event.outcome(), Some(Outcome::DeniedNotAllowed));
            assert_eq!(event.detail["reason"], says);
        }
    }
}

#[rstest]
#[case::breaker_tripped(true, None, 503)]
#[case::no_broker_token(false, Some("broker-token"), 401)]
#[tokio::test]
async fn a_tripped_breaker_or_a_missing_token_refuses_before_anything_is_recorded(
    #[case] tripped: bool,
    #[case] token: Option<&str>,
    #[case] status: u16,
) {
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let broker = RunningBroker::start(vec![policy(vec![server(&fake, &["search"])], None)], |b| {
        b.breaker().store(tripped, Ordering::SeqCst);
        b.with_auth_token(token.map(String::from))
    })
    .await;

    let answer = Client::modern(&broker)
        .exchange(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}), &[])
        .await;

    assert_eq!(answer.status, status, "{}", answer.text);
    assert!(broker.events().is_empty());
    assert!(fake.received().is_empty());
    assert!(
        metrics(&broker)
            .await
            .contains("qontain_mcp_denied_total 1")
    );
}

#[tokio::test]
async fn a_legacy_session_is_the_brokers_and_hides_the_servers_id() {
    let fake = FakeMcp::start(Config {
        session: Some(UPSTREAM_SESSION.into()),
        ..Config::with_tools(&["search"])
    })
    .await;
    let broker = broker_for(&fake, &["search"]).await;
    let mut client = Client::legacy(&broker);

    let opened = client.initialize().await;
    let listed = client
        .exchange(&client.request(1, "tools/list", json!({})), &[])
        .await;
    let session = client.session.clone().unwrap();
    let deleted = client
        .http
        .delete(&client.url)
        .header("mcp-session-id", &session)
        .header("mcp-protocol-version", LEGACY)
        .send()
        .await
        .unwrap();
    let after = client
        .exchange(&client.request(2, "ping", json!({})), &[])
        .await;

    assert!(session.starts_with("qms-"), "{session}");
    assert_eq!(
        listed.header("mcp-session-id"),
        None,
        "an answer in a session opened another"
    );
    for answer in [&opened, &listed] {
        assert!(!answer.text.contains(UPSTREAM_SESSION), "{}", answer.text);
        assert!(answer.headers.values().all(|v| v != UPSTREAM_SESSION));
    }
    let capabilities = &opened.message()["result"]["capabilities"];
    assert_eq!(
        *capabilities,
        json!({"tools": {"listChanged": true}, "logging": {}})
    );
    let received = fake.received();
    let initialize = &received[0];
    assert_eq!(initialize.header("mcp-protocol-version"), None);
    assert_eq!(initialize.body["params"]["capabilities"], json!({}));
    assert_eq!(received[1].rpc_method(), Some("notifications/initialized"));
    for in_session in &received[1..] {
        assert_eq!(in_session.header("mcp-session-id"), Some(UPSTREAM_SESSION));
    }
    assert_eq!(deleted.status(), 200);
    assert_eq!(received.last().unwrap().method, "DELETE");
    assert_eq!(after.status, 404);
    assert_eq!(
        fake.received().len(),
        received.len(),
        "the ended session reached the server"
    );
}

#[tokio::test]
async fn a_session_the_server_ended_ends_at_the_broker_too() {
    let fake = FakeMcp::start(Config {
        session: Some(UPSTREAM_SESSION.into()),
        ..Config::with_tools(&["search"])
    })
    .await;
    let broker = broker_for(&fake, &["search"]).await;
    let mut client = Client::legacy(&broker);
    client.initialize().await;
    fake.end_sessions();

    let ended = client
        .exchange(&client.request(1, "ping", json!({})), &[])
        .await;
    let reached = fake.received().len();
    let again = client
        .exchange(&client.request(2, "ping", json!({})), &[])
        .await;

    assert_eq!(ended.status, 404, "{}", ended.text);
    assert!(ended.text.contains("initialize"), "{}", ended.text);
    assert_eq!(again.status, 404);
    assert_eq!(fake.received().len(), reached);
    let events = broker.events();
    let ending = mcp_events(&events)
        .into_iter()
        .find(|e| e.detail["session_ended"] == true)
        .expect("the ending was recorded");
    assert_eq!(ending.outcome(), Some(Outcome::Ok));
}

#[tokio::test]
async fn a_legacy_server_without_sessions_is_relayed_without_one() {
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let broker = broker_for(&fake, &["search"]).await;
    let mut client = Client::legacy(&broker);

    let opened = client.initialize().await;
    let pong = client.call(1, "ping", json!({})).await;

    assert_eq!(opened.header("mcp-session-id"), None);
    assert_eq!(pong["result"], json!({}));
    assert_eq!(fake.calls("ping")[0].header("mcp-session-id"), None);
}

#[tokio::test]
async fn a_modern_discovery_loses_the_capabilities_the_broker_does_not_relay() {
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let broker = broker_for(&fake, &["search"]).await;
    let client = Client::modern(&broker);

    let discovered = client.call(1, "server/discover", json!({})).await;
    let level = client
        .call(2, "logging/setLevel", json!({"level": "info"}))
        .await;

    assert_eq!(discovered["result"]["capabilities"], json!({"tools": {}}));
    assert_eq!(level["result"], json!({}));
    assert_eq!(fake.calls("logging/setLevel").len(), 1);
}

/// A broker that sends upstream as real brokers do, through the
/// destination guard.
async fn guarded_broker(files: &BrokerFiles, servers: Vec<McpServer>) -> SocketAddr {
    let usage = UsageStore::with_path(files.usage_path.clone()).unwrap();
    let broker = EgressBroker::new(usage);
    let log = EventLog::create_at("test-run", files.events_path.clone()).unwrap();
    broker.attach_event_log(Arc::new(log)).await;
    broker.try_register(policy(servers, None)).await.unwrap();
    common::network::serve_broker(broker).await
}

#[rstest]
#[case::a_loopback_server_not_marked_private(false, false)]
#[case::a_private_server(true, true)]
#[tokio::test]
async fn a_server_on_a_private_address_is_reached_only_when_marked_private(
    #[case] private: bool,
    #[case] reached: bool,
) {
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let scheme = if private { "http" } else { "https" };
    let url = format!("{scheme}://127.0.0.1:{}/mcp", fake.addr.port());
    let files = BrokerFiles::new();
    let addr = guarded_broker(
        &files,
        vec![McpServer::new(SERVER, &url, private, &["search"]).unwrap()],
    )
    .await;

    let answer = Client::at(addr, SERVER, MODERN)
        .call(1, "ping", json!({}))
        .await;

    assert_eq!(fake.received().len(), usize::from(reached));
    if reached {
        assert_eq!(answer["result"], json!({}));
    } else {
        assert_eq!(answer["error"]["code"], -32004);
        assert!(
            answer["error"]["message"]
                .as_str()
                .unwrap()
                .contains("private"),
            "{answer}"
        );
    }
}

#[rstest]
#[case::a_redirect("redirect", "redirect")]
#[case::another_id("other_id", "without a JSON-RPC response")]
#[tokio::test]
async fn an_answer_that_is_not_a_response_to_the_call_fails_and_still_counts(
    #[case] tool: &str,
    #[case] says: &str,
) {
    let fake = FakeMcp::start(Config::with_tools(&[tool])).await;
    let broker = broker_for(&fake, &[tool]).await;

    let answer = Client::modern(&broker)
        .call(1, "tools/call", call_params(tool))
        .await;

    assert_eq!(answer["error"]["code"], -32004);
    assert!(
        answer["error"]["message"].as_str().unwrap().contains(says),
        "{answer}"
    );
    assert_eq!(broker.usage(AGENT).tool_calls, 1);
    assert_eq!(fake.received().len(), 2, "a redirect was followed");
    let counted = metrics(&broker).await;
    assert!(
        counted.contains("qontain_mcp_upstream_errors_total 1"),
        "{counted}"
    );
    assert!(counted.contains("qontain_mcp_denied_total 0"), "{counted}");
}

#[tokio::test]
async fn an_answer_over_the_body_limit_fails_and_still_counts() {
    let fake = FakeMcp::start(Config::with_tools(&["big"])).await;
    let broker = RunningBroker::start(vec![policy(vec![server(&fake, &["big"])], None)], |b| {
        b.with_max_body_bytes(16 * 1024)
    })
    .await;

    let answer = Client::modern(&broker)
        .call(1, "tools/call", call_params("big"))
        .await;

    assert_eq!(answer["error"]["code"], -32004);
    assert!(
        answer["error"]["message"]
            .as_str()
            .unwrap()
            .contains("size limit")
    );
    assert_eq!(broker.usage(AGENT).tool_calls, 1);
}

#[rstest]
#[case::refusing_the_call(
    401,
    true,
    "mcp_upstream_unauthorized",
    "refused the broker's credential"
)]
#[case::refusing_the_tool_list(
    401,
    false,
    "mcp_upstream_unauthorized",
    "refused the broker's credential"
)]
#[case::failing_the_tool_list(
    500,
    false,
    "mcp_upstream_failed",
    "cannot read the MCP server's tool list"
)]
#[case::not_finding_the_call(404, true, "mcp_upstream_failed", "without a JSON-RPC response")]
#[tokio::test]
async fn a_server_refusing_the_brokers_request_is_an_upstream_error(
    #[case] status: u16,
    #[case] listed_first: bool,
    #[case] reason: &str,
    #[case] says: &str,
) {
    const CHALLENGE: &str =
        "Bearer resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource\"";
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let broker = broker_for(&fake, &["search"]).await;
    let client = Client::modern(&broker);
    if listed_first {
        client.call(1, "tools/list", json!({})).await;
    }
    fake.configure(|c| {
        c.status = Some((
            reqwest::StatusCode::from_u16(status).unwrap(),
            Some(CHALLENGE),
        ))
    });

    let answer = client.call(2, "tools/call", call_params("search")).await;

    assert_eq!(denial(&answer)["reason"], reason);
    assert_eq!(denial(&answer)["status"], 502);
    assert!(
        answer["error"]["message"].as_str().unwrap().contains(says),
        "{answer}"
    );
    let counted = u64::from(listed_first);
    assert_eq!(
        broker.usage(AGENT).tool_calls,
        counted,
        "the call was charged wrongly"
    );
    if listed_first && status == 401 {
        assert_eq!(last_mcp(&broker).detail["www_authenticate"], CHALLENGE);
    }
}

#[tokio::test]
async fn an_event_stream_is_relayed_event_by_event_with_only_the_notifications_the_broker_relays() {
    let fake = FakeMcp::start(Config::with_tools(&["chatty"])).await;
    let broker = broker_for(&fake, &["chatty"]).await;
    let client = Client::modern(&broker);

    let answer = client
        .exchange(&client.request(5, "tools/call", call_params("chatty")), &[])
        .await;

    assert!(answer.is_stream());
    assert_eq!(answer.header("x-accel-buffering"), Some("no"));
    assert!(answer.text.contains(": keep-alive\n\n"), "{}", answer.text);
    assert!(answer.text.contains("id: 7\n"), "{}", answer.text);
    assert!(
        !answer.text.contains("resources/updated"),
        "{}",
        answer.text
    );
    let messages = answer.events();
    assert_eq!(messages.len(), 2, "{messages:?}");
    assert_eq!(messages[0]["method"], "notifications/progress");
    assert_eq!(messages[1]["id"], 5);
    assert_eq!(messages[1]["result"]["content"][0]["text"], "done");
    let event = last_mcp(&broker);
    assert_eq!(event.outcome(), Some(Outcome::Ok));
    assert_eq!(event.detail["content_type"], "text/event-stream");
    assert_eq!(
        event.detail["notifications"][0]["method"],
        "notifications/progress"
    );
    assert_eq!(event.detail["notifications_body"][0], messages[0]);
    assert_eq!(
        event.detail["dropped_notifications"],
        json!(["notifications/resources/updated"])
    );
    assert_eq!(broker.usage(AGENT).tool_calls, 1);
    let counted = metrics(&broker).await;
    assert!(
        counted.contains("qontain_mcp_requests_total 1"),
        "{counted}"
    );
    assert!(counted.contains("qontain_mcp_denied_total 0"), "{counted}");
}

#[rstest]
#[case::an_unparseable_event("garbled", 1)]
#[case::a_response_to_another_request("stray", 1)]
#[case::a_cut_connection("cut", 1)]
#[case::no_event_at_all("silent", 0)]
#[tokio::test]
async fn a_stream_the_broker_cannot_classify_ends_with_an_upstream_error(
    #[case] tool: &str,
    #[case] counted: u64,
) {
    let fake = FakeMcp::start(Config::with_tools(&[tool])).await;
    let broker = broker_for(&fake, &[tool]).await;
    let client = Client::modern(&broker);

    let answer = client
        .exchange(&client.request(1, "tools/call", call_params(tool)), &[])
        .await;

    assert!(!answer.text.contains("not json"), "{}", answer.text);
    let last = answer.message();
    assert_eq!(last["id"], 1);
    assert_eq!(last["error"]["code"], -32004);
    assert_eq!(broker.usage(AGENT).tool_calls, counted);
    let event = last_mcp(&broker);
    assert_eq!(event.outcome(), Some(Outcome::BackendFailed));
    assert_eq!(event.detail["reason"], "mcp_upstream_failed");
}

#[rstest]
#[case::modern(MODERN, false)]
#[case::legacy(LEGACY, true)]
#[tokio::test]
async fn an_agent_closing_the_stream_cancels_the_call(
    #[case] version: &'static str,
    #[case] told: bool,
) {
    use futures_util::StreamExt;
    let fake = FakeMcp::start(Config::with_tools(&["hang"])).await;
    let broker = broker_for(&fake, &["hang"]).await;
    let client = Client::at(broker.addr, SERVER, version);
    let response = client
        .post(&client.request(9, "tools/call", call_params("hang")), &[])
        .await;
    let mut body = response.bytes_stream();
    let first = body.next().await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&first).contains("notifications/progress"));

    drop(body);

    wait_until("the call is recorded as cancelled", || {
        broker
            .events()
            .iter()
            .any(|e| e.kind == EventKind::Mcp && e.outcome() == Some(Outcome::Cancelled))
    })
    .await;
    assert_eq!(broker.usage(AGENT).tool_calls, 1);
    let cancellations = fake.calls("notifications/cancelled");
    assert_eq!(cancellations.len(), usize::from(told));
    if told {
        assert_eq!(cancellations[0].body["params"]["requestId"], 9);
    }
}

/// A broker whose required recorder fails on its first write.
async fn failing_recorder(files: &BrokerFiles, fake: &FakeMcp, tools: &[&str]) -> SocketAddr {
    let usage = UsageStore::with_path(files.usage_path.clone()).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage).with_recorder_required(true);
    let log = EventLog::create_at("test-run", "/dev/full".into()).unwrap();
    broker.attach_event_log(Arc::new(log)).await;
    broker
        .try_register(policy(vec![server(fake, tools)], None))
        .await
        .unwrap();
    common::network::serve_broker(broker).await
}

#[rstest]
#[case::a_refusal("tools/call", json!({"name": "rm", "arguments": {}}))]
#[case::an_answer("ping", json!({}))]
#[tokio::test]
async fn an_answer_a_required_recorder_cannot_record_is_refused(
    #[case] method: &str,
    #[case] params: Value,
) {
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let files = BrokerFiles::new();
    let addr = failing_recorder(&files, &fake, &["search"]).await;
    let client = Client::at(addr, SERVER, MODERN);

    let answer = client
        .exchange(&client.request(1, method, params), &[])
        .await;

    assert_eq!(answer.status, 503, "{}", answer.text);
    assert!(answer.text.contains("flight recorder"), "{}", answer.text);
}

#[tokio::test]
async fn a_stream_a_required_recorder_cannot_record_is_cut() {
    let fake = FakeMcp::start(Config::with_tools(&["chatty"])).await;
    let files = BrokerFiles::new();
    let addr = failing_recorder(&files, &fake, &["chatty"]).await;
    let client = Client::at(addr, SERVER, MODERN);

    let response = client
        .post(&client.request(1, "tools/call", call_params("chatty")), &[])
        .await;

    assert_eq!(response.status(), 200);
    assert!(response.text().await.is_err(), "the stream ended cleanly");
}

#[tokio::test]
async fn a_broker_whose_required_recorder_is_missing_refuses_before_anything() {
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let files = BrokerFiles::new();
    let usage = UsageStore::with_path(files.usage_path.clone()).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage).with_recorder_required(true);
    broker
        .try_register(policy(vec![server(&fake, &["search"])], None))
        .await
        .unwrap();
    let addr = common::network::serve_broker(broker).await;

    let answer = Client::at(addr, SERVER, MODERN)
        .exchange(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}), &[])
        .await;

    assert_eq!(answer.status, 503, "{}", answer.text);
    assert!(fake.received().is_empty());
}

#[tokio::test]
async fn a_session_ends_at_the_broker_even_when_the_server_cannot_be_told() {
    let fake = FakeMcp::start(Config {
        session: Some(UPSTREAM_SESSION.into()),
        ..Config::with_tools(&["search"])
    })
    .await;
    let files = BrokerFiles::new();
    let (broker, addr) =
        kept_broker(&files, vec![policy(vec![server(&fake, &["search"])], None)]).await;
    let mut client = Client::at(addr, SERVER, LEGACY);
    client.initialize().await;
    let gone = format!("http://127.0.0.1:{}/mcp", dropping_upstream().await.port());
    let unreachable = McpServer::new(SERVER, &gone, true, &["search"]).unwrap();
    broker
        .try_register(policy(vec![unreachable], None))
        .await
        .unwrap();

    let deleted = client
        .http
        .delete(&client.url)
        .header("mcp-session-id", client.session.clone().unwrap())
        .send()
        .await
        .unwrap();
    let after = client
        .exchange(&client.request(1, "ping", json!({})), &[])
        .await;

    assert_eq!(deleted.status(), 502);
    assert_eq!(after.status, 404);
}

#[rstest]
#[case::a_cut_json_body("cut_json", "could not be read", 0)]
#[case::a_notification_instead_of_an_answer("notifies", "without a JSON-RPC response", 1)]
#[tokio::test]
async fn a_json_answer_the_broker_cannot_read_fails_and_counts_only_if_it_arrived(
    #[case] tool: &str,
    #[case] says: &str,
    #[case] counted: u64,
) {
    let fake = FakeMcp::start(Config::with_tools(&[tool])).await;
    let broker =
        RunningBroker::start(vec![policy(vec![server(&fake, &[tool])], Some(5))], |b| b).await;

    let answer = Client::modern(&broker)
        .call(1, "tools/call", call_params(tool))
        .await;

    assert_eq!(answer["error"]["code"], -32004);
    assert!(
        answer["error"]["message"].as_str().unwrap().contains(says),
        "{answer}"
    );
    assert_eq!(broker.usage(AGENT).tool_calls, counted);
}

#[tokio::test]
async fn a_servers_error_to_an_unreadable_request_is_relayed_with_the_agents_id() {
    let fake = FakeMcp::start(Config::with_tools(&["null_error"])).await;
    let broker = broker_for(&fake, &["null_error"]).await;
    let client = Client::modern(&broker);

    let answer = client
        .exchange(
            &client.request(4, "tools/call", call_params("null_error")),
            &[],
        )
        .await;

    assert_eq!(answer.status, 400);
    let message = answer.message();
    assert_eq!(message["id"], 4);
    assert_eq!(message["error"]["code"], -32600);
    assert_eq!(broker.usage(AGENT).tool_calls, 1);
    assert_eq!(last_mcp(&broker).outcome(), Some(Outcome::Ok));
}

#[tokio::test]
async fn a_servers_version_error_reaches_the_agent_unchanged_and_opens_no_session() {
    let fake = FakeMcp::start(Config {
        session: Some(UPSTREAM_SESSION.into()),
        ..Config::with_tools(&["search"])
    })
    .await;
    let broker = broker_for(&fake, &["search"]).await;
    let client = Client::at(broker.addr, SERVER, REFUSED_VERSION);

    let answer = client
        .exchange(
            &client.request(
                0,
                "initialize",
                json!({"protocolVersion": REFUSED_VERSION, "capabilities": {}}),
            ),
            &[],
        )
        .await;

    assert_eq!(answer.status, 400);
    assert_eq!(answer.header("mcp-session-id"), None);
    let message = answer.message();
    assert_eq!(message["error"]["code"], -32022);
    assert_eq!(message["error"]["data"]["supported"], json!(["2025-11-25"]));
}

#[tokio::test]
async fn a_notification_the_server_refuses_is_an_upstream_error() {
    let fake = FakeMcp::start(Config::with_tools(&["search"])).await;
    let broker = broker_for(&fake, &["search"]).await;
    fake.configure(|c| c.status = Some((reqwest::StatusCode::INTERNAL_SERVER_ERROR, None)));

    let answer = Client::modern(&broker)
        .exchange(
            &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            &[],
        )
        .await;

    assert_eq!(answer.status, 400);
    assert_eq!(answer.message()["error"]["code"], -32004);
    assert_eq!(last_mcp(&broker).outcome(), Some(Outcome::BackendFailed));
}

#[tokio::test]
async fn a_stream_over_the_body_limit_ends_with_an_upstream_error_and_still_counts() {
    let fake = FakeMcp::start(Config {
        stream: true,
        ..Config::with_tools(&["big"])
    })
    .await;
    let broker = RunningBroker::start(vec![policy(vec![server(&fake, &["big"])], None)], |b| {
        b.with_max_body_bytes(16 * 1024)
    })
    .await;

    let answer = Client::modern(&broker)
        .call(1, "tools/call", call_params("big"))
        .await;

    assert_eq!(answer["error"]["code"], -32004);
    assert!(
        answer["error"]["message"]
            .as_str()
            .unwrap()
            .contains("size limit"),
        "{answer}"
    );
    assert_eq!(broker.usage(AGENT).tool_calls, 1);
}

#[tokio::test]
async fn under_record_metadata_a_stream_keeps_hashes_and_names_but_no_bodies() {
    let fake = FakeMcp::start(Config::with_tools(&["chatty"])).await;
    let mut metadata = policy(vec![server(&fake, &["chatty"])], None);
    metadata.record = RecordMode::Metadata;
    let broker = RunningBroker::start(vec![metadata], |b| b).await;
    let client = Client::modern(&broker);

    let answer = client
        .exchange(&client.request(1, "tools/call", call_params("chatty")), &[])
        .await;

    assert!(answer.text.contains("retry: 1000\n\n"), "{}", answer.text);
    let event = last_mcp(&broker);
    assert_eq!(
        event.detail["notifications"][0]["method"],
        "notifications/progress"
    );
    assert_eq!(
        event.detail["notifications"][0]["sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    for body in ["notifications_body", "response_body", "request_body"] {
        assert!(event.detail.get(body).is_none(), "{body} was recorded");
    }
    assert!(event.detail["response_sha256"].is_string());
    assert!(event.detail["request_sha256"].is_string());
}

#[tokio::test]
async fn every_refusal_and_failure_is_logged_naming_the_agent_and_server() {
    let (logs, _capturing) = common::logs::capture();
    let fake = FakeMcp::start(Config {
        session: Some(UPSTREAM_SESSION.into()),
        ..Config::with_tools(&["search", "sampler", "hang"])
    })
    .await;
    let files = BrokerFiles::new();
    let (broker, addr) = kept_broker(
        &files,
        vec![policy(
            vec![server(&fake, &["search", "sampler", "hang"])],
            None,
        )],
    )
    .await;
    let mut client = Client::at(addr, SERVER, LEGACY);
    client.initialize().await;

    let wiki = Client::at(addr, "wiki", MODERN);
    wiki.exchange(&wiki.request(1, "ping", json!({})), &[])
        .await;
    client
        .call(2, "tools/call", call_params("delete_repository"))
        .await;
    client.call(3, "tools/call", call_params("sampler")).await;
    let hanging = client
        .post(&client.request(4, "tools/call", call_params("hang")), &[])
        .await;
    let mut body = hanging.bytes_stream();
    futures_util::StreamExt::next(&mut body)
        .await
        .unwrap()
        .unwrap();
    fake.configure(|c| c.status = Some((reqwest::StatusCode::INTERNAL_SERVER_ERROR, None)));
    drop(body);
    wait_until("the cancellation was refused", || {
        !logs.lines_with("MCP server refused a message").is_empty()
    })
    .await;
    client.call(5, "ping", json!({})).await;
    fake.configure(|c| c.status = None);
    let gone = format!("http://127.0.0.1:{}/mcp", dropping_upstream().await.port());
    broker
        .try_register(policy(
            vec![McpServer::new(SERVER, &gone, true, &["search"]).unwrap()],
            None,
        ))
        .await
        .unwrap();
    client.call(6, "ping", json!({})).await;
    client
        .http
        .delete(&client.url)
        .header("mcp-session-id", client.session.clone().unwrap())
        .send()
        .await
        .unwrap();

    let agent = format!("agent={AGENT}");
    for (message, detail, names_the_agent) in [
        ("MCP request denied", "mcp_server_not_allowed", true),
        ("MCP request refused", "mcp_tool_not_allowed", true),
        (
            "refused on the agent's behalf",
            "sampling/createMessage",
            true,
        ),
        ("MCP server refused a message", "status=500", false),
        ("MCP request refused", "mcp_upstream_failed", true),
        ("MCP server request failed", "server=issues", true),
        (
            "Cannot end the MCP session at the server",
            "server=issues",
            true,
        ),
    ] {
        let lines = logs.lines_with(message);
        assert!(
            lines
                .iter()
                .any(|l| l.contains(detail) && (!names_the_agent || l.contains(&agent))),
            "no {message:?} line with {detail}:\n{}",
            logs.text()
        );
    }
}

#[tokio::test]
async fn an_open_stream_holds_one_of_the_agents_in_flight_slots_until_it_ends() {
    use futures_util::StreamExt;
    let fake = FakeMcp::start(Config::with_tools(&["hang"])).await;
    let mut capped = policy(vec![server(&fake, &["hang"])], None);
    capped.budget = Some(Budget {
        max_concurrent_requests: Some(1),
        ..Default::default()
    });
    let broker = RunningBroker::start(vec![capped], |b| b).await;
    let client = Client::modern(&broker);
    let streaming = client
        .post(&client.request(1, "tools/call", call_params("hang")), &[])
        .await;
    let mut body = streaming.bytes_stream();
    body.next().await.unwrap().unwrap();

    let refused = client.call(2, "ping", json!({})).await;
    drop(body);
    wait_until("the stream's slot is free", || {
        broker
            .events()
            .iter()
            .any(|e| e.outcome() == Some(Outcome::Cancelled))
    })
    .await;
    let admitted = client.call(3, "ping", json!({})).await;

    assert_eq!(refused["error"]["code"], -32002);
    assert_eq!(denial(&refused)["reason"], "concurrency_limit");
    assert_eq!(denial(&refused)["status"], 429);
    assert_eq!(admitted["result"], json!({}));
    assert_eq!(fake.calls("ping").len(), 1);
}

#[tokio::test]
async fn a_tool_from_any_page_of_the_agents_listing_is_callable_without_listing_again() {
    let fake = FakeMcp::start(Config {
        page_size: 1,
        ..Config::with_tools(&["search", "admin", "get_issue"])
    })
    .await;
    let broker = broker_for(&fake, &ALLOWED).await;
    let client = Client::modern(&broker);
    let mut cursor: Option<String> = None;
    for page in 0.. {
        let params = cursor.take().map_or(json!({}), |c| json!({"cursor": c}));
        let answer = client.call(page, "tools/list", params).await;
        match answer["result"]["nextCursor"].as_str() {
            Some(next) => cursor = Some(next.into()),
            None => break,
        }
    }

    let first = client.call(10, "tools/call", call_params("search")).await;
    let last = client
        .call(11, "tools/call", call_params("get_issue"))
        .await;

    assert!(first.get("result").is_some(), "{first}");
    assert!(last.get("result").is_some(), "{last}");
    assert_eq!(fake.calls("tools/list").len(), 3, "the broker listed again");
}

#[rstest]
#[case::after_the_server_sent_something("hang", 1)]
#[case::before_the_server_sent_anything("mute", 0)]
#[tokio::test]
async fn a_cancelled_call_counts_only_if_the_server_had_started_answering(
    #[case] tool: &str,
    #[case] counted: u64,
) {
    use futures_util::StreamExt;
    let fake = FakeMcp::start(Config::with_tools(&[tool])).await;
    let broker =
        RunningBroker::start(vec![policy(vec![server(&fake, &[tool])], Some(5))], |b| b).await;
    let client = Client::modern(&broker);
    let response = client
        .post(&client.request(1, "tools/call", call_params(tool)), &[])
        .await;
    assert_eq!(response.status(), 200);
    let mut body = response.bytes_stream();
    if counted == 1 {
        body.next().await.unwrap().unwrap();
    }

    drop(body);

    wait_until("the call is recorded as cancelled", || {
        broker
            .events()
            .iter()
            .any(|e| e.outcome() == Some(Outcome::Cancelled))
    })
    .await;
    assert_eq!(broker.usage(AGENT).tool_calls, counted);
}
