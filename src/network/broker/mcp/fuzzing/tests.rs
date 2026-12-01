use super::*;
use rstest::rstest;

fn allowed() -> Vec<String> {
    vec!["get_issue".to_string()]
}

fn schema() -> Value {
    serde_json::json!({
        "type": "object",
        "properties": {"id": {"type": "integer"}},
        "required": ["id"],
    })
}

#[rstest]
#[case::not_json("{", "mcp_parse_error")]
#[case::not_json_rpc(r#"{"id":1}"#, "mcp_invalid_request")]
#[case::a_response(r#"{"jsonrpc":"2.0","id":1,"result":{}}"#, "mcp_invalid_request")]
#[case::a_resource_read(
    r#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"x://y"}}"#,
    "mcp_method_not_allowed"
)]
#[case::a_notification_never_relayed(
    r#"{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}"#,
    "mcp_method_not_allowed"
)]
#[case::a_tool_not_allowed(
    r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_repo"}}"#,
    "mcp_tool_not_allowed"
)]
#[case::arguments_that_are_not_an_object(
    r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_issue","arguments":[7]}}"#,
    "mcp_arguments_invalid"
)]
#[case::arguments_the_schema_refuses(
    r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_issue","arguments":{"id":"7"}}}"#,
    "mcp_arguments_invalid"
)]
fn a_message_the_broker_refuses_names_the_reason(#[case] body: &str, #[case] reason: &str) {
    match agent_message(body.as_bytes(), &allowed(), Some(&schema())) {
        Verdict::Refused { reason: got, code } => {
            assert_eq!(got, reason);
            assert!(code < 0, "{code}");
        }
        other => panic!("{body}: {other:?}"),
    }
}

#[test]
fn an_allowed_call_with_valid_arguments_is_called_whatever_its_id() {
    let call = |id: u32| {
        format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"get_issue","arguments":{{"id":7}}}}}}"#
        )
    };
    let first = agent_message(call(1).as_bytes(), &allowed(), Some(&schema()));
    let Verdict::Called { tool, .. } = &first else {
        panic!("{first:?}");
    };
    assert_eq!(tool, "get_issue");
    assert_eq!(
        agent_message(call(2).as_bytes(), &allowed(), Some(&schema())),
        first,
        "the request hash leaves the id out"
    );
}

#[rstest]
#[case::a_listing(r#"{"jsonrpc":"2.0","id":"a","method":"tools/list"}"#, "tools/list")]
#[case::a_ping(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#, "ping")]
#[case::a_cancellation(
    r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#,
    "notifications/cancelled"
)]
fn other_relayed_messages_keep_their_method(#[case] body: &str, #[case] method: &str) {
    match agent_message(body.as_bytes(), &allowed(), None) {
        Verdict::Relayed { method: got, .. } => assert_eq!(got, method),
        other => panic!("{body}: {other:?}"),
    }
}

#[test]
fn a_tool_listing_keeps_only_the_allowed_tools() {
    let mut result = serde_json::json!({
        "tools": [{"name": "get_issue"}, {"name": "delete_repo"}, {"title": "nameless"}],
        "nextCursor": "c2",
    });
    let (kept, removed) = list_tools(&mut result, &allowed());
    assert_eq!(kept, ["get_issue"]);
    assert_eq!(removed, ["delete_repo", ""]);
    assert_eq!(
        result,
        serde_json::json!({"tools": [{"name": "get_issue"}], "nextCursor": "c2"})
    );
}
