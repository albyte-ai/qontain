use super::*;
use crate::network::broker::EgressBroker;
use crate::state::usage::UsageStore;
use rstest::rstest;
use serde_json::json;

struct Fixture {
    _dir: tempfile::TempDir,
    state: Arc<BrokerState>,
    server: McpServer,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = EgressBroker::new_insecure_for_tests(usage);
    Fixture {
        state: broker.state.clone(),
        server: McpServer::new("issues", "https://mcp.example.com/mcp", false, &["search"])
            .unwrap(),
        _dir: dir,
    }
}

fn finish(
    fixture: &Fixture,
    method: &str,
    answer: Value,
) -> (Result<Map<String, Value>, Refusal>, Message) {
    let mut answer = Message::from_value(answer).unwrap();
    let context = ResultContext {
        state: &fixture.state,
        agent: "a",
        server: &fixture.server,
        method,
        first_page: true,
    };
    (finish_result(&context, &mut answer), answer)
}

#[test]
fn a_tools_list_result_is_cut_to_the_allowlist_and_remembered() {
    let fixture = fixture();
    let (fields, answer) = finish(
        &fixture,
        "tools/list",
        json!({"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"search"},{"name":"rm"}]}}),
    );

    let fields = fields.unwrap();
    assert_eq!(
        answer.result().unwrap()["tools"],
        json!([{"name":"search"}])
    );
    assert_eq!(fields["result_type"], "complete");
    assert_eq!(
        fields["filtered"],
        json!([{"name":"rm","why":"not_allowed"}])
    );
    assert_eq!(fields["tools"][0]["name"], "search");
    assert_eq!(fields["tools"][0]["sha256"].as_str().unwrap().len(), 64);
    assert!(matches!(
        fixture.state.mcp.catalog.lookup("a", "issues", "search"),
        super::super::catalog::Known::Listed(_)
    ));
    assert!(
        fixture
            .state
            .metrics
            .render_prometheus()
            .contains("qontain_mcp_tools_filtered_total 1")
    );
}

#[rstest]
#[case::failed(json!({"content":[],"isError":true}), true)]
#[case::succeeded(json!({"content":[]}), false)]
fn a_tool_calls_result_records_whether_the_tool_failed(
    #[case] result: Value,
    #[case] is_error: bool,
) {
    let fixture = fixture();
    let (fields, _) = finish(
        &fixture,
        "tools/call",
        json!({"jsonrpc":"2.0","id":1,"result":result}),
    );
    assert_eq!(fields.unwrap()["is_error"], is_error);
}

#[rstest]
#[case::initialize("initialize")]
#[case::discover("server/discover")]
fn a_servers_capabilities_for_refused_methods_never_reach_the_agent(#[case] method: &str) {
    let fixture = fixture();
    let (_, answer) = finish(
        &fixture,
        method,
        json!({"jsonrpc":"2.0","id":1,"result":{"capabilities":{"tools":{},"resources":{}}}}),
    );
    assert_eq!(
        answer.result().unwrap()["capabilities"],
        json!({"tools":{}})
    );
}

#[test]
fn an_error_answer_is_recorded_as_an_error_and_left_unchanged() {
    let fixture = fixture();
    let error = json!({"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"boom"}});
    let (fields, answer) = finish(&fixture, "tools/call", error.clone());
    assert_eq!(fields.unwrap()["result_type"], "error");
    assert_eq!(Value::Object(answer.object), error);
}

#[test]
fn a_result_asking_the_client_for_input_is_refused() {
    let fixture = fixture();
    let (fields, _) = finish(
        &fixture,
        "tools/call",
        json!({"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required","inputRequests":{}}}),
    );
    assert_eq!(fields.unwrap_err().reason, Reason::ServerRequestDenied);
}

#[test]
fn an_agent_gets_its_broker_session_id_and_stream_headers() {
    let mut response = Response::new(Body::empty());
    set_stream_headers(&mut response);
    set_session(&mut response, Some("qms-1"));
    set_session(&mut response, Some("not\nsendable"));
    let headers = response.headers();
    assert_eq!(headers[header::CONTENT_TYPE], "text/event-stream");
    assert_eq!(headers["x-accel-buffering"], "no");
    assert_eq!(headers[header::CACHE_CONTROL], "no-cache");
    assert_eq!(headers["mcp-session-id"], "qms-1");
}

#[test]
fn a_stream_is_over_the_limit_only_past_it() {
    assert!(!exceeds(0, 16));
    assert!(!exceeds(16, 16));
    assert!(exceeds(17, 16));
}
