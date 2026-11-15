//! `/tools/{tool}`: a tool call reaches its host-side backend only when the
//! tool is in the agent's `tools_allowed` and `max_tool_calls` has room, and
//! only a call the backend answered within the body limit is charged.

mod common {
    pub mod budget_stores;
    pub mod logs;
    pub mod network;
    pub mod streaming_upstreams;
    pub mod upstreams;
}

use common::budget_stores::{Refusal, RefusingBudgets, STORE_ERROR};
use common::network::{AGENT, LOOPBACK_IP, RunningBroker};
use common::streaming_upstreams::{End, Streamed, streaming_upstream};
use common::upstreams::{RecordingUpstream, Reply, dropping_upstream};
use qontain::network::broker::{AgentPolicy, UNKNOWN_AGENT};
use qontain::spec::{Budget, BudgetAction};
use qontain::state::events::{EventKind, Outcome, sha256_hex};
use rstest::rstest;

const TOOL: &str = "search";
const TOOL_RESULT: &str = "tool-result";
const TOOL_RESULT_TYPE: &str = "application/x-tool-result";
/// An address no test client sends from.
const OTHER_AGENT_IP: &str = "10.0.0.7";
const BODY_LIMIT: usize = 16 * 1024;

fn tool_backend() -> Reply {
    Reply::new(TOOL_RESULT_TYPE, TOOL_RESULT)
}

fn policy(ip: &str, tools: &[&str], max_tool_calls: Option<u64>) -> AgentPolicy {
    AgentPolicy {
        agent_name: AGENT.into(),
        source_ips: vec![ip.into()],
        tools_allowed: tools.iter().map(|t| t.to_string()).collect(),
        budget: max_tool_calls.map(|max| Budget {
            max_tool_calls: Some(max),
            on_exceed: BudgetAction::Stop,
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn endpoint(backend: impl std::fmt::Display) -> String {
    format!("http://{backend}/")
}

async fn call(broker: &RunningBroker, tool: &str, body: &str) -> reqwest::Response {
    reqwest::Client::new()
        .post(broker.url(&format!("/tools/{tool}")))
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn an_allowed_tool_call_reaches_its_backend_is_relayed_charged_and_recorded() {
    let backend = RecordingUpstream::start(tool_backend()).await;
    let broker = RunningBroker::start(vec![policy(LOOPBACK_IP, &[TOOL], None)], |b| {
        b.with_tool_endpoint(TOOL, &endpoint(backend.addr))
    })
    .await;
    let arguments = r#"{"query":"rust containers"}"#;

    let response = call(&broker, TOOL, arguments).await;

    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["content-type"], TOOL_RESULT_TYPE);
    assert_eq!(response.text().await.unwrap(), TOOL_RESULT);
    let received = backend.received();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].body_text(), arguments);
    assert_eq!(
        received[0].header_values("content-type"),
        ["application/json"]
    );
    assert_eq!(broker.usage(AGENT).tool_calls, 1);

    let events = broker.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, EventKind::ToolCall);
    assert_eq!(events[0].outcome(), Some(Outcome::Ok));
    let detail = &events[0].detail;
    assert_eq!(detail["tool"], TOOL);
    assert_eq!(detail["request_body"], arguments);
    assert_eq!(detail["request_sha256"], sha256_hex(arguments.as_bytes()));
    assert_eq!(detail["response_body"], TOOL_RESULT);
    assert_eq!(detail["content_type"], TOOL_RESULT_TYPE);
}

#[rstest]
#[case::not_in_tools_allowed(
    LOOPBACK_IP,
    &["web-search"],
    "tools_allowed",
    Outcome::DeniedNotAllowed,
    AGENT
)]
#[case::unregistered_source(
    OTHER_AGENT_IP,
    &["terminal"],
    "unknown source",
    Outcome::DeniedUnknownSource,
    UNKNOWN_AGENT
)]
#[tokio::test]
async fn a_tool_call_the_agent_may_not_make_is_refused_before_the_backend(
    #[case] agent_ip: &str,
    #[case] tools_allowed: &[&str],
    #[case] refusal: &str,
    #[case] outcome: Outcome,
    #[case] recorded_agent: &str,
) {
    const CALLED: &str = "terminal";
    let backend = RecordingUpstream::start(tool_backend()).await;
    let broker = RunningBroker::start(vec![policy(agent_ip, tools_allowed, None)], |b| {
        b.with_tool_endpoint(CALLED, &endpoint(backend.addr))
    })
    .await;

    let response = call(&broker, CALLED, "rm -rf /").await;

    assert_eq!(response.status(), 403);
    let body = response.text().await.unwrap();
    assert!(body.contains(refusal), "{body}");
    assert_eq!(backend.hits(), 0, "the backend was called");
    assert_eq!(broker.usage(AGENT).tool_calls, 0);
    let events = broker.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, EventKind::ToolCall);
    assert_eq!(events[0].outcome(), Some(outcome));
    assert_eq!(events[0].agent, recorded_agent);
}

#[tokio::test]
async fn once_max_tool_calls_is_reached_a_call_is_refused_before_the_backend() {
    const MAX_TOOL_CALLS: u64 = 2;
    let backend = RecordingUpstream::start(tool_backend()).await;
    let broker = RunningBroker::start(
        vec![policy(LOOPBACK_IP, &[TOOL], Some(MAX_TOOL_CALLS))],
        |b| b.with_tool_endpoint(TOOL, &endpoint(backend.addr)),
    )
    .await;

    for n in 0..MAX_TOOL_CALLS {
        assert_eq!(call(&broker, TOOL, &n.to_string()).await.status(), 200);
    }
    let refused = call(&broker, TOOL, "over").await;

    assert_eq!(refused.status(), 429);
    assert!(refused.text().await.unwrap().contains("max_tool_calls"));
    assert_eq!(backend.hits() as u64, MAX_TOOL_CALLS);
    assert_eq!(broker.usage(AGENT).tool_calls, MAX_TOOL_CALLS);
    let events = broker.events();
    assert_eq!(
        events.last().unwrap().outcome(),
        Some(Outcome::DeniedBudget)
    );
}

/// How a failing tool's backend fails.
enum Failure {
    NoBackend,
    DropsTheConnection,
    RepliesOverTheBodyLimit,
    StreamsPastTheBodyLimit,
    BreaksOffMidReply,
}

#[rstest]
#[case::no_backend(Failure::NoBackend, 501, "no backend", Outcome::NoBackend)]
#[case::backend_drops_the_connection(
    Failure::DropsTheConnection,
    502,
    "tool backend request failed",
    Outcome::BackendFailed
)]
#[case::reply_over_the_body_limit(
    Failure::RepliesOverTheBodyLimit,
    502,
    "size limit",
    Outcome::BackendFailed
)]
#[case::reply_streamed_past_the_body_limit(
    Failure::StreamsPastTheBodyLimit,
    502,
    "size limit",
    Outcome::BackendFailed
)]
#[case::reply_broken_off(
    Failure::BreaksOffMidReply,
    502,
    "tool backend response could not be read",
    Outcome::BackendFailed
)]
#[tokio::test]
async fn a_failed_tool_call_charges_nothing_against_max_tool_calls(
    #[case] failure: Failure,
    #[case] status: u16,
    #[case] refusal: &str,
    #[case] outcome: Outcome,
) {
    const FAILING: &str = "flaky";
    const ATTEMPTS: usize = 3;
    const WITHIN_LIMIT: usize = 1000;
    let working =
        RecordingUpstream::start(Reply::new("text/plain", "y".repeat(WITHIN_LIMIT))).await;
    let failing = match failure {
        Failure::NoBackend => None,
        Failure::DropsTheConnection => Some(dropping_upstream().await),
        Failure::RepliesOverTheBodyLimit => Some(
            RecordingUpstream::start(Reply::new("text/plain", "y".repeat(4 * BODY_LIMIT)))
                .await
                .addr,
        ),
        Failure::StreamsPastTheBodyLimit => Some(
            streaming_upstream(Streamed::ok(
                "text/plain",
                vec!["y".repeat(BODY_LIMIT / 2); 4],
                End::Complete,
            ))
            .await,
        ),
        Failure::BreaksOffMidReply => Some(
            streaming_upstream(Streamed::ok(
                "text/plain",
                vec!["partial".into()],
                End::BrokenOff,
            ))
            .await,
        ),
    };
    let broker = RunningBroker::start(vec![policy(LOOPBACK_IP, &[FAILING, TOOL], Some(1))], |b| {
        let b = b
            .with_max_body_bytes(BODY_LIMIT)
            .with_tool_endpoint(TOOL, &endpoint(working.addr));
        match failing {
            Some(addr) => b.with_tool_endpoint(FAILING, &endpoint(addr)),
            None => b,
        }
    })
    .await;

    for _ in 0..ATTEMPTS {
        let response = call(&broker, FAILING, "x").await;
        assert_eq!(response.status(), status);
        let body = response.text().await.unwrap();
        assert!(body.contains(refusal), "{body}");
    }

    assert_eq!(broker.usage(AGENT).tool_calls, 0);
    let events = broker.events();
    assert_eq!(events.len(), ATTEMPTS);
    assert!(events.iter().all(|e| e.outcome() == Some(outcome)));
    let within = call(&broker, TOOL, "x").await;
    assert_eq!(within.status(), 200, "the one allowed call was spent");
    assert_eq!(within.text().await.unwrap().len(), WITHIN_LIMIT);
    assert_eq!(call(&broker, TOOL, "x").await.status(), 429);
    assert_eq!(broker.usage(AGENT).tool_calls, 1);
    assert_eq!(working.hits(), 1);
}

#[tokio::test]
async fn a_backend_reply_without_a_content_type_is_relayed_without_one() {
    let backend = streaming_upstream(Streamed {
        content_type: None,
        ..Streamed::ok("unused", vec![TOOL_RESULT.into()], End::Complete)
    })
    .await;
    let broker = RunningBroker::start(vec![policy(LOOPBACK_IP, &[TOOL], None)], |b| {
        b.with_tool_endpoint(TOOL, &endpoint(backend))
    })
    .await;

    let response = call(&broker, TOOL, "{}").await;

    assert_eq!(response.status(), 200);
    assert!(
        response.headers().get("content-type").is_none(),
        "{:?}",
        response.headers()
    );
    assert_eq!(response.text().await.unwrap(), TOOL_RESULT);
    assert!(broker.events()[0].detail["content_type"].is_null());
}

#[rstest]
#[case::lease_expired(
    Refusal::Unavailable,
    503,
    "budget store unavailable",
    "Tool denied: budget store unavailable"
)]
#[case::store_failed(Refusal::Fails, 500, "usage store unavailable", STORE_ERROR)]
#[tokio::test]
async fn a_tool_call_the_budget_store_cannot_reserve_is_refused_before_the_backend(
    #[case] refusal: Refusal,
    #[case] status: u16,
    #[case] message: &str,
    #[case] logged: &str,
) {
    let (logs, _logging) = common::logs::capture();
    let backend = RecordingUpstream::start(tool_backend()).await;
    let budgets = RefusingBudgets::new(refusal);
    let store = budgets.clone();
    let broker = RunningBroker::start(vec![policy(LOOPBACK_IP, &[TOOL], Some(5))], |b| {
        b.with_tool_endpoint(TOOL, &endpoint(backend.addr))
            .with_budget_store(store)
    })
    .await;

    let response = call(&broker, TOOL, "{}").await;

    assert_eq!(response.status(), status);
    assert!(response.text().await.unwrap().contains(message));
    assert_eq!(budgets.asked(), 1);
    assert_eq!(backend.hits(), 0, "the backend was called");
    assert_eq!(broker.usage(AGENT).tool_calls, 0);
    let metrics = reqwest::get(broker.url("/metrics"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics.contains("qontain_tool_denied_total 1"), "{metrics}");
    assert!(metrics.contains("qontain_tool_calls_total 0"), "{metrics}");
    let denial = logs.lines_with(logged);
    assert_eq!(denial.len(), 1, "{}", logs.text());
    assert!(denial[0].contains(AGENT), "{denial:?}");
    let events = broker.events();
    if refusal == Refusal::Unavailable {
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].outcome(), Some(Outcome::DeniedBudget));
        assert_eq!(events[0].detail["reason"], "budget_store_unavailable");
    } else {
        assert!(events.is_empty(), "{events:?}");
    }
}

/// Set in the child process a test re-runs itself in.
const CHILD_ENV: &str = "QONTAIN_TOOLS_TEST_CHILD";
/// A tool name with a `-`, read from `QONTAIN_TOOL_WEB_SEARCH`.
const ENV_TOOL: &str = "web-search";
const ENV_TOOL_BACKEND: &str = "QONTAIN_TOOL_WEB_SEARCH";

/// Run `test` in a child process of this test binary with `backend` as
/// [`ENV_TOOL_BACKEND`], since the environment is the process's; whether it
/// passed. The current runtime keeps serving while the child runs.
async fn passes_in_a_child(test: &str, backend: &str) -> bool {
    let output = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env(CHILD_ENV, "1")
        .env(ENV_TOOL_BACKEND, backend)
        .output()
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let passed = output.status.success() && stdout.contains("1 passed");
    if !passed {
        eprintln!("{stdout}\n{}", String::from_utf8_lossy(&output.stderr));
    }
    passed
}

#[rstest]
#[case::named_by_the_environment(true, 200)]
#[case::an_empty_variable(false, 501)]
#[tokio::test]
async fn a_tool_without_a_configured_backend_uses_the_one_its_variable_names(
    #[case] named: bool,
    #[case] status: u16,
) {
    let test = format!(
        "a_tool_without_a_configured_backend_uses_the_one_its_variable_names::case_{}",
        if named {
            "1_named_by_the_environment"
        } else {
            "2_an_empty_variable"
        }
    );
    if std::env::var_os(CHILD_ENV).is_none() {
        let backend = RecordingUpstream::start(tool_backend()).await;
        let named_backend = if named {
            endpoint(backend.addr)
        } else {
            String::new()
        };
        assert!(passes_in_a_child(&test, &named_backend).await, "{test}");
        assert_eq!(backend.hits(), usize::from(named));
        return;
    }
    let broker = RunningBroker::start(vec![policy(LOOPBACK_IP, &[ENV_TOOL], None)], |b| b).await;

    let response = call(&broker, ENV_TOOL, "{}").await;

    assert_eq!(response.status(), status);
    if named {
        assert_eq!(response.text().await.unwrap(), TOOL_RESULT);
    }
}
