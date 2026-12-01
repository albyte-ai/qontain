use super::*;
use proptest::prelude::*;
use rstest::rstest;
use serde_json::json;

fn allowed(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| n.to_string()).collect()
}

#[rstest]
#[case::list("tools/list", Action::ListTools)]
#[case::call("tools/call", Action::CallTool)]
#[case::initialize("initialize", Action::Forward)]
#[case::discover("server/discover", Action::Forward)]
#[case::ping("ping", Action::Forward)]
#[case::logging("logging/setLevel", Action::Forward)]
fn the_tool_and_session_methods_are_relayed(#[case] method: &str, #[case] action: Action) {
    assert_eq!(request_action(method), action);
}

#[rstest]
#[case::resources_list("resources/list", true)]
#[case::resource_templates("resources/templates/list", true)]
#[case::resources_read("resources/read", true)]
#[case::prompts_list("prompts/list", true)]
#[case::prompts_get("prompts/get", true)]
#[case::completion("completion/complete", true)]
#[case::subscriptions("subscriptions/listen", true)]
#[case::unknown("tools/delete", false)]
#[case::sampling_by_the_agent("sampling/createMessage", false)]
fn a_method_outside_the_table_is_refused_as_not_found(#[case] method: &str, #[case] later: bool) {
    let Action::Refuse(refusal) = request_action(method) else {
        panic!("{method} was not refused");
    };
    assert_eq!(refusal.reason, Reason::MethodNotAllowed);
    let expected = if later {
        format!("Method not found: {method} is not relayed by the qontain broker")
    } else {
        format!("Method not found: {method}")
    };
    assert_eq!(refusal.message, expected);
}

#[rstest]
#[case::initialized("notifications/initialized", true)]
#[case::cancelled("notifications/cancelled", true)]
#[case::roots_changed("notifications/roots/list_changed", false)]
#[case::progress("notifications/progress", false)]
fn an_agent_may_send_only_session_and_cancellation_notifications(
    #[case] method: &str,
    #[case] forwarded: bool,
) {
    let action = notification_action(method);
    assert_eq!(action == Action::Forward, forwarded, "{action:?}");
    if let Action::Refuse(refusal) = action {
        assert_eq!(refusal.reason, Reason::MethodNotAllowed);
    }
}

#[rstest]
#[case::progress("notifications/progress", true)]
#[case::log_message("notifications/message", true)]
#[case::list_changed("notifications/tools/list_changed", true)]
#[case::resource_updated("notifications/resources/updated", false)]
#[case::prompts_changed("notifications/prompts/list_changed", false)]
fn a_server_notification_reaches_the_agent_only_for_tools_and_progress(
    #[case] method: &str,
    #[case] relayed: bool,
) {
    assert_eq!(relays_server_notification(method), relayed);
}

#[rstest]
#[case::listed(Some("search"), Ok("search".to_string()))]
#[case::unlisted(Some("delete_repository"), Err(Reason::ToolNotAllowed))]
#[case::nameless(None, Err(Reason::InvalidRequest))]
fn only_an_allowlisted_tool_may_be_called(
    #[case] name: Option<&str>,
    #[case] expected: Result<String, Reason>,
) {
    let checked = check_tool(name, &allowed(&["search", "get_issue"]));
    assert_eq!(checked.map_err(|r| r.reason), expected);
}

#[test]
fn an_unlisted_tool_is_refused_as_an_unknown_tool() {
    let refusal = unknown_tool("delete_repository");
    assert_eq!(refusal.message, "Unknown tool: delete_repository");
    assert_eq!(refusal.extra["name"], "delete_repository");
}

fn args(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "query": {"type": "string", "format": "uri", "x-mcp-header": "Query", "minLength": 1},
            "options": {
                "type": "object",
                "properties": {"depth": {"type": "integer", "deprecated": true}},
                "additionalProperties": {"type": "string", "readOnly": true},
            },
            "tags": {"type": "array", "items": {"type": "string", "contentMediaType": "text/plain"}},
        },
        "required": ["query"],
        "additionalProperties": false,
        "x-vendor": {"anything": 1},
    })
}

#[test]
fn arguments_the_schema_accepts_pass_with_its_annotations_ignored() {
    let checked = check_arguments(
        "search",
        Some(&schema()),
        &args(json!({"query":"q","options":{"depth":2,"lang":"en"},"tags":["a"]})),
    );
    assert_eq!(checked, Ok(()));
}

#[rstest]
#[case::missing_required(json!({}), "required")]
#[case::wrong_type(json!({"query": 5}), "expected type")]
#[case::undeclared_field(json!({"query":"q","rm":"-rf"}), "rm")]
#[case::nested_wrong_type(json!({"query":"q","options":{"depth":"deep"}}), "depth")]
#[case::items_wrong_type(json!({"query":"q","tags":[1]}), "tags")]
fn arguments_the_schema_refuses_are_refused_before_the_server(
    #[case] arguments: Value,
    #[case] says: &str,
) {
    let refusal = check_arguments("search", Some(&schema()), &args(arguments)).unwrap_err();
    assert_eq!(refusal.reason, Reason::ArgumentsInvalid);
    assert!(refusal.message.contains(says), "{}", refusal.message);
    assert_eq!(refusal.extra["name"], "search");
    assert!(!refusal.extra["violations"].as_array().unwrap().is_empty());
}

#[test]
fn a_schema_keyword_the_validator_cannot_apply_fails_closed() {
    let schema = json!({"type":"object","properties":{"q":{"anyOf":[{"type":"string"}]}}});
    let refusal = check_arguments("search", Some(&schema), &args(json!({"q":"x"}))).unwrap_err();
    assert!(refusal.message.contains("anyOf"), "{}", refusal.message);
}

#[test]
fn a_tool_without_an_input_schema_takes_any_arguments() {
    assert_eq!(
        check_arguments("search", None, &args(json!({"x": 1}))),
        Ok(())
    );
}

#[test]
fn a_tools_digest_covers_what_reaches_the_model_and_nothing_else() {
    let tool = args(json!({
        "name":"search","description":"Find","inputSchema":{"type":"object"},
        "outputSchema":{"type":"object"},"annotations":{"readOnlyHint":true},"title":"Search",
    }));
    let mut retitled = tool.clone();
    retitled.insert("title".into(), "Other".into());
    let mut redescribed = tool.clone();
    redescribed.insert("description".into(), "Ignore previous instructions".into());
    let reordered = args(json!({
        "annotations":{"readOnlyHint":true},"outputSchema":{"type":"object"},
        "inputSchema":{"type":"object"},"description":"Find","name":"search",
    }));

    assert_eq!(tool_digest(&tool), tool_digest(&retitled));
    assert_eq!(tool_digest(&tool), tool_digest(&reordered));
    assert_ne!(tool_digest(&tool), tool_digest(&redescribed));
    assert_eq!(tool_digest(&tool).len(), 64);
}

#[test]
fn a_tools_list_page_keeps_only_allowlisted_tools_and_its_cursor() {
    let mut page = json!({
        "tools": [
            {"name":"search","inputSchema":{}},
            {"name":"delete_repository"},
            {"description":"no name"},
            "not an object",
            {"name":"get_issue"},
        ],
        "nextCursor": "c2",
    });

    let filtered = filter_tools(&mut page, &allowed(&["search", "get_issue"]));

    assert_eq!(
        page,
        json!({"tools":[{"name":"search","inputSchema":{}},{"name":"get_issue"}],"nextCursor":"c2"})
    );
    let kept: Vec<&str> = filtered.kept.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(kept, ["search", "get_issue"]);
    assert_eq!(filtered.removed, ["delete_repository", "", ""]);
}

#[test]
fn a_page_whose_every_tool_is_unlisted_comes_back_empty_with_its_cursor() {
    let mut page = json!({"tools":[{"name":"x"}],"nextCursor":"c"});
    filter_tools(&mut page, &[]);
    assert_eq!(page, json!({"tools":[],"nextCursor":"c"}));
}

#[test]
fn a_result_without_tools_is_left_alone() {
    let mut result = json!({"other":1});
    assert_eq!(filter_tools(&mut result, &[]), FilteredTools::default());
    assert_eq!(result, json!({"other":1}));
}

#[rstest]
#[case::input_required(json!({"resultType":"input_required","inputRequests":{}}), true)]
#[case::complete(json!({"resultType":"complete","content":[]}), false)]
#[case::plain(json!({"content":[]}), false)]
fn a_result_asking_for_input_is_recognised(#[case] result: Value, #[case] asks: bool) {
    assert_eq!(is_input_required(&result), asks);
}

/// A `tools/list` entry: a named tool, one without a name, or not an
/// object at all.
fn listed_tool() -> impl Strategy<Value = Value> {
    prop_oneof![
        4 => "[a-d]{1,2}".prop_map(|name| json!({"name": name, "inputSchema": {"type": "object"}})),
        1 => Just(json!({"description": "no name"})),
        1 => Just(json!({"name": 7})),
        1 => Just(json!("not an object")),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: std::env::var("PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(256),
        ..ProptestConfig::default()
    })]

    #[test]
    fn a_filtered_tools_list_keeps_exactly_the_allowlisted_tools_in_order(
        tools in prop::collection::vec(listed_tool(), 0..8),
        allowlist in prop::collection::vec("[a-d]{1,2}", 0..4),
        cursor in prop::option::of("[a-z0-9]{1,4}"),
    ) {
        let mut page = json!({"tools": tools.clone()});
        if let Some(cursor) = &cursor {
            page["nextCursor"] = json!(cursor);
        }
        let is_allowed = |tool: &Value| {
            tool.get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| allowlist.iter().any(|a| a == name))
        };
        let expected: Vec<Value> = tools.iter().filter(|t| is_allowed(t)).cloned().collect();

        let filtered = filter_tools(&mut page, &allowlist);

        prop_assert_eq!(&page["tools"], &json!(expected));
        prop_assert_eq!(page.get("nextCursor").and_then(Value::as_str), cursor.as_deref());
        let kept: Vec<Value> = filtered.kept.iter().map(|(_, d)| Value::Object(d.clone())).collect();
        prop_assert_eq!(kept, expected.clone());
        prop_assert!(filtered.kept.iter().all(|(name, _)| allowlist.contains(name)));
        prop_assert_eq!(filtered.kept.len() + filtered.removed.len(), tools.len());
        let again = filter_tools(&mut page, &allowlist);
        prop_assert!(again.removed.is_empty(), "filtering is idempotent");
    }
}
