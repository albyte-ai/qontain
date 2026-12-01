use super::*;
use rstest::rstest;
use serde_json::json;

fn message(value: Value) -> Message {
    Message::from_value(value).unwrap()
}

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    pairs
        .iter()
        .map(|(k, v)| {
            (
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            )
        })
        .collect()
}

fn initialize(version: Option<&str>) -> Message {
    let mut params = json!({"capabilities": {}});
    if let Some(version) = version {
        params["protocolVersion"] = version.into();
    }
    message(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":params}))
}

fn ping(meta_version: Option<&str>) -> Message {
    let mut value = json!({"jsonrpc":"2.0","id":1,"method":"ping","params":{}});
    if let Some(version) = meta_version {
        value["params"]["_meta"] = json!({"io.modelcontextprotocol/protocolVersion": version});
    }
    message(value)
}

#[rstest]
#[case::initialize_without_header(initialize(Some("2025-11-25")), &[], "2025-11-25", Era::Legacy)]
#[case::initialize_with_matching_header(
    initialize(Some("2025-06-18")),
    &[("mcp-protocol-version", "2025-06-18")],
    "2025-06-18",
    Era::Legacy
)]
#[case::legacy_request(ping(None), &[("mcp-protocol-version", "2025-11-25")], "2025-11-25", Era::Legacy)]
#[case::modern_request(
    ping(Some("2026-07-28")),
    &[("mcp-protocol-version", "2026-07-28")],
    "2026-07-28",
    Era::Modern
)]
#[case::modern_request_without_meta(ping(None), &[("mcp-protocol-version", "2026-07-28")], "2026-07-28", Era::Modern)]
#[case::legacy_meta_is_not_compared(
    ping(Some("2026-07-28")),
    &[("mcp-protocol-version", "2025-11-25")],
    "2025-11-25",
    Era::Legacy
)]
fn the_era_follows_the_version_the_agent_chose(
    #[case] message: Message,
    #[case] sent: &[(&str, &str)],
    #[case] version: &str,
    #[case] era: Era,
) {
    assert_eq!(
        negotiate(&message, &headers(sent)).unwrap(),
        Negotiated {
            version: version.into(),
            era
        }
    );
}

#[rstest]
#[case::initialize_without_version(initialize(None), &[], Reason::UnsupportedProtocolVersion)]
#[case::initialize_with_the_modern_version(initialize(Some("2026-07-28")), &[], Reason::UnsupportedProtocolVersion)]
#[case::initialize_with_an_unknown_version(initialize(Some("2024-11-05")), &[], Reason::UnsupportedProtocolVersion)]
#[case::initialize_header_disagrees(
    initialize(Some("2025-11-25")),
    &[("mcp-protocol-version", "2025-06-18")],
    Reason::HeaderMismatch
)]
#[case::missing_header(ping(None), &[], Reason::UnsupportedProtocolVersion)]
#[case::unknown_version(ping(None), &[("mcp-protocol-version", "2025-03-26")], Reason::UnsupportedProtocolVersion)]
#[case::meta_disagrees(
    ping(Some("2025-11-25")),
    &[("mcp-protocol-version", "2026-07-28")],
    Reason::HeaderMismatch
)]
fn a_version_the_broker_does_not_relay_is_refused_before_the_server(
    #[case] message: Message,
    #[case] sent: &[(&str, &str)],
    #[case] reason: Reason,
) {
    let refusal = negotiate(&message, &headers(sent)).unwrap_err();
    assert_eq!(refusal.reason, reason);
    if reason == Reason::UnsupportedProtocolVersion {
        assert_eq!(
            refusal.extra["supported"],
            json!(["2025-06-18", "2025-11-25", "2026-07-28"])
        );
    }
}

fn call(name: &str) -> Message {
    message(json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name}}))
}

#[rstest]
#[case::none(&[], true)]
#[case::matching(&[("mcp-method", "tools/call"), ("mcp-name", "search")], true)]
#[case::method_differs(&[("mcp-method", "tools/list")], false)]
#[case::name_differs(&[("mcp-name", "delete")], false)]
#[case::name_not_text(&[("mcp-name", "")], false)]
fn mirrored_headers_must_say_what_the_body_says(#[case] sent: &[(&str, &str)], #[case] ok: bool) {
    let checked = check_headers(&call("search"), &headers(sent));
    assert_eq!(checked.is_ok(), ok, "{checked:?}");
    if let Err(refusal) = checked {
        assert_eq!(refusal.reason, Reason::HeaderMismatch);
    }
}

#[test]
fn a_name_header_on_a_method_without_a_name_is_a_mismatch() {
    let refusal = check_headers(&ping(None), &headers(&[("mcp-name", "x")])).unwrap_err();
    assert_eq!(refusal.reason, Reason::HeaderMismatch);
}

fn region_schema() -> Value {
    json!({"type":"object","properties":{
        "region": {"type":"string","x-mcp-header":"Region"},
        "count": {"type":"integer","x-mcp-header":true},
        "flag": {"type":"boolean","x-mcp-header":false},
        "bad": {"type":"string","x-mcp-header":"no spaces"},
        "plain": {"type":"string"},
    }})
}

fn arguments(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

#[test]
fn parameter_headers_are_built_from_the_arguments() {
    let built = param_headers(
        &headers(&[("mcp-param-region", "eu")]),
        &region_schema(),
        &arguments(json!({"region":"eu","count":3,"bad":"x","plain":"p"})),
    )
    .unwrap();
    let built: Vec<(String, String)> = built
        .into_iter()
        .map(|(n, v)| (n.to_string(), v.to_str().unwrap().to_string()))
        .collect();
    assert_eq!(
        built,
        [
            ("mcp-param-count".to_string(), "3".to_string()),
            ("mcp-param-region".to_string(), "eu".to_string()),
        ]
    );
}

#[test]
fn an_agent_header_for_the_only_mirrored_parameter_is_accepted() {
    let schema = json!({"properties": {"region": {"type": "string", "x-mcp-header": "Region"}}});
    let built = param_headers(
        &headers(&[("mcp-param-region", "eu")]),
        &schema,
        &arguments(json!({"region": "eu"})),
    )
    .unwrap();
    assert_eq!(built.len(), 1);
    assert_eq!(built[0].1, "eu");
}

#[test]
fn a_parameter_value_a_header_cannot_carry_is_not_mirrored() {
    let built = param_headers(
        &HeaderMap::new(),
        &region_schema(),
        &arguments(json!({"region":"line\nbreak"})),
    )
    .unwrap();
    assert!(built.is_empty(), "{built:?}");
}

#[rstest]
#[case::disagrees(&[("mcp-param-region", "us")], json!({"region":"eu"}))]
#[case::argument_missing(&[("mcp-param-region", "eu")], json!({}))]
#[case::names_no_parameter(&[("mcp-param-plain", "p")], json!({"plain":"p"}))]
fn a_parameter_header_that_disagrees_with_the_arguments_is_refused(
    #[case] sent: &[(&str, &str)],
    #[case] args: Value,
) {
    let refusal = param_headers(&headers(sent), &region_schema(), &arguments(args)).unwrap_err();
    assert_eq!(refusal.reason, Reason::HeaderMismatch);
}

#[test]
fn a_schema_without_properties_mirrors_nothing() {
    assert!(
        param_headers(&HeaderMap::new(), &Value::Null, &Map::new())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn initialize_loses_every_capability_that_lets_a_server_ask_the_client() {
    let mut init = message(
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":"2025-11-25",
            "capabilities":{"sampling":{},"elicitation":{},"roots":{"listChanged":true},"experimental":{}},
        }}),
    );
    rewrite_request(&mut init);
    assert_eq!(
        init.params().unwrap()["capabilities"],
        json!({"experimental":{}})
    );
}

#[test]
fn modern_metadata_keeps_only_what_the_broker_recognises() {
    let mut call = message(
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
            "name":"search",
            "capabilities":{"sampling":{}},
            "_meta":{
                "io.modelcontextprotocol/protocolVersion":"2026-07-28",
                "io.modelcontextprotocol/clientInfo":{"name":"c"},
                "io.modelcontextprotocol/clientCapabilities":{"sampling":{},"roots":{},"other":{}},
                "io.modelcontextprotocol/unknown":1,
                "progressToken":"p1",
            },
        }}),
    );
    rewrite_request(&mut call);
    let params = call.params().unwrap();
    assert_eq!(
        params["capabilities"],
        json!({"sampling":{}}),
        "only initialize's own capabilities are its"
    );
    assert_eq!(
        params["_meta"],
        json!({
            "io.modelcontextprotocol/protocolVersion":"2026-07-28",
            "io.modelcontextprotocol/clientInfo":{"name":"c"},
            "io.modelcontextprotocol/clientCapabilities":{"other":{}},
            "progressToken":"p1",
        })
    );
}

#[rstest]
#[case::no_params(json!({"jsonrpc":"2.0","id":1,"method":"ping"}))]
#[case::no_meta(json!({"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":1}}))]
#[case::meta_without_capabilities(json!({"jsonrpc":"2.0","id":1,"method":"ping","params":{"_meta":{"k":1}}}))]
#[case::initialize_without_capabilities(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}))]
#[case::capabilities_not_an_object(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":"all"}}))]
#[case::client_capabilities_not_an_object(json!({"jsonrpc":"2.0","id":1,"method":"ping","params":{
    "_meta":{"io.modelcontextprotocol/clientCapabilities":"all"}}}))]
fn a_request_with_nothing_to_remove_is_unchanged(#[case] value: Value) {
    let mut unchanged = message(value.clone());
    rewrite_request(&mut unchanged);
    assert_eq!(Value::Object(unchanged.object), value);
}

#[test]
fn a_servers_capabilities_for_refused_methods_are_removed() {
    let mut result = json!({"capabilities":{"tools":{},"resources":{},"prompts":{},"completions":{},"logging":{}}});
    strip_server_capabilities(&mut result);
    assert_eq!(result, json!({"capabilities":{"tools":{},"logging":{}}}));
    let mut without = json!({"serverInfo":{}});
    strip_server_capabilities(&mut without);
    assert_eq!(without, json!({"serverInfo":{}}));
}

fn names(headers: &HeaderMap) -> Vec<&str> {
    let mut names: Vec<&str> = headers.keys().map(|k| k.as_str()).collect();
    names.sort();
    names
}

#[test]
fn a_modern_request_mirrors_its_method_and_name_and_names_no_agent_header() {
    let negotiated = Negotiated {
        version: MODERN_VERSION.into(),
        era: Era::Modern,
    };
    let param = (
        HeaderName::from_static("mcp-param-region"),
        HeaderValue::from_static("eu"),
    );

    let built = upstream_headers(&call("search"), &negotiated, None, vec![param]);

    assert_eq!(
        names(&built),
        [
            "accept",
            "accept-encoding",
            "content-type",
            "mcp-method",
            "mcp-name",
            "mcp-param-region",
            "mcp-protocol-version"
        ]
    );
    assert_eq!(built["mcp-protocol-version"], MODERN_VERSION);
    assert_eq!(built["mcp-method"], "tools/call");
    assert_eq!(built["mcp-name"], "search");
    assert_eq!(built["accept"], "application/json, text/event-stream");
}

#[test]
fn a_legacy_request_carries_the_servers_session_and_initialize_no_version() {
    let negotiated = Negotiated {
        version: "2025-11-25".into(),
        era: Era::Legacy,
    };

    let in_session = upstream_headers(&call("search"), &negotiated, Some("up-1"), Vec::new());
    let opening = upstream_headers(
        &initialize(Some("2025-11-25")),
        &negotiated,
        None,
        Vec::new(),
    );
    let unsendable = upstream_headers(&call("bad\nname"), &negotiated, Some("bad\nid"), Vec::new());

    assert_eq!(in_session["mcp-session-id"], "up-1");
    assert_eq!(in_session["mcp-protocol-version"], "2025-11-25");
    assert!(!in_session.contains_key("mcp-method"));
    assert!(!in_session.contains_key("mcp-name"));
    assert!(!opening.contains_key("mcp-protocol-version"));
    assert!(!unsendable.contains_key("mcp-session-id"));
}

#[test]
fn a_modern_message_without_a_name_mirrors_only_its_method() {
    let negotiated = Negotiated {
        version: MODERN_VERSION.into(),
        era: Era::Modern,
    };
    let built = upstream_headers(&ping(None), &negotiated, None, Vec::new());
    assert_eq!(built["mcp-method"], "ping");
    assert!(!built.contains_key("mcp-name"));
}

#[test]
fn the_canonical_hash_ignores_the_id_and_client_metadata() {
    let sent = |id: Value, meta: Value| {
        message(
            json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{
                "name":"search","arguments":{"q":"a","n":1},"_meta":meta,
            }}),
        )
    };
    let first = sent(
        json!(1),
        json!({"io.modelcontextprotocol/protocolVersion":"2026-07-28","progressToken":"a"}),
    );
    let again = sent(
        json!("other"),
        json!({"progressToken":"b","io.modelcontextprotocol/protocolVersion":"2026-07-28",
               "io.modelcontextprotocol/clientInfo":{"name":"x"}}),
    );
    let another_version = sent(
        json!(1),
        json!({"io.modelcontextprotocol/protocolVersion":"2025-11-25"}),
    );
    let no_meta = message(
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
            "name":"search","arguments":{"n":1,"q":"a"},
        }}),
    );
    let only_client_meta = sent(json!(1), json!({"progressToken":"a"}));

    assert_eq!(canonical_sha256(&first), canonical_sha256(&again));
    assert_ne!(canonical_sha256(&first), canonical_sha256(&another_version));
    assert_eq!(
        canonical_sha256(&no_meta),
        canonical_sha256(&only_client_meta)
    );
    assert_ne!(canonical_sha256(&first), canonical_sha256(&no_meta));
}

#[test]
fn canonical_json_sorts_every_objects_keys() {
    let value = json!({"b":[{"z":1,"a":null}],"a":"x\"y","c":{"y":true,"x":1.5}});
    assert_eq!(
        canonical_json(&value),
        r#"{"a":"x\"y","b":[{"a":null,"z":1}],"c":{"x":1.5,"y":true}}"#
    );
    assert_eq!(canonical_json(&json!([])), "[]");
    assert_eq!(
        canonical_json(&json!([2, 1])),
        "[2,1]",
        "arrays keep their order"
    );
    assert_eq!(canonical_json(&json!({})), "{}");
}

#[rstest]
#[case::stream(Some("text/event-stream; charset=utf-8"), true)]
#[case::json(Some("application/json"), false)]
#[case::not_text(Some("text/event-stream\u{80}"), false)]
#[case::absent(None, false)]
fn an_event_stream_is_told_by_its_content_type(#[case] value: Option<&str>, #[case] stream: bool) {
    let header = value.map(|v| HeaderValue::from_bytes(v.as_bytes()).unwrap());
    assert_eq!(is_event_stream(header.as_ref()), stream);
}

#[test]
fn an_answer_the_broker_sends_a_modern_server_mirrors_no_method() {
    let negotiated = Negotiated {
        version: MODERN_VERSION.into(),
        era: Era::Modern,
    };
    let answer = message(json!({"jsonrpc":"2.0","id":"srv-1","error":{"code":-32601}}));
    let built = upstream_headers(&answer, &negotiated, None, Vec::new());
    assert!(!built.contains_key("mcp-method"));
    assert!(!built.contains_key("mcp-name"));
    assert_eq!(built["mcp-protocol-version"], MODERN_VERSION);
}
