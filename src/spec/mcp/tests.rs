use super::*;
use rstest::rstest;

fn server(yaml: &str) -> McpServerSpec {
    serde_yaml::from_str(yaml).unwrap()
}

fn map(yaml: &str) -> McpMap {
    serde_yaml::from_str(yaml).unwrap()
}

#[test]
fn a_server_takes_tool_names_and_pinned_entries() {
    let spec = server(
        "url: https://mcp.example.com/mcp\ntools:\n  - search_issues\n  - {name: get_issue}\n",
    );
    assert_eq!(spec.tool_names(), ["search_issues", "get_issue"]);
    assert_eq!(spec.tools[1].sha256, None);
    let pinned = server("url: https://x.example/mcp\ntools: [{name: get, sha256: ab}]\n");
    assert_eq!(pinned.tools[0].sha256.as_deref(), Some("ab"));
}

#[rstest]
#[case::not_a_string_or_map("tools: [5]\n", "a tool name or a map")]
#[case::unknown_tool_field("tools: [{name: a, pin: b}]\n", "unknown field")]
#[case::unknown_server_field("urls: [x]\n", "unknown field")]
fn a_malformed_server_entry_does_not_parse(#[case] yaml: &str, #[case] says: &str) {
    let err = serde_yaml::from_str::<McpServerSpec>(yaml)
        .unwrap_err()
        .to_string();
    assert!(err.contains(says), "{err}");
}

#[test]
fn a_server_serializes_back_to_what_was_written() {
    let spec = server(
        "url: https://mcp.example.com/mcp\nprivate: true\ntools: [a, {name: b, sha256: ff}]\n",
    );
    let text = serde_yaml::to_string(&spec).unwrap();
    assert_eq!(serde_yaml::from_str::<McpServerSpec>(&text).unwrap(), spec);
    assert!(text.contains("- a\n"), "{text}");
    assert!(!text.contains("credential"), "{text}");
    let bare = serde_json::to_value(McpServerSpec::default()).unwrap();
    assert_eq!(bare, serde_json::json!({}));
}

#[rstest]
#[case::https("url: https://mcp.example.com/mcp\n")]
#[case::private_http("url: http://10.0.0.5:8080/mcp\nprivate: true\n")]
#[case::private_https("url: https://localhost/mcp\nprivate: true\n")]
#[case::with_credential(
    "url: https://mcp.example.com/mcp\ncredential: {header: authorization, scheme: Bearer, from_env: TOKEN}\n"
)]
#[case::with_tools("url: https://mcp.example.com/mcp\ntools: [a, b]\n")]
fn a_well_formed_server_validates(#[case] yaml: &str) {
    let url = server(yaml).validate().unwrap().expect("a server at a url");
    assert!(url.host_str().is_some());
}

#[rstest]
#[case::not_a_url("url: mcp.example.com\n", "is not a URL")]
#[case::neither_url_nor_command("tools: [a]\n", "set url (a Streamable HTTP server) or command")]
#[case::both_url_and_command(
    "url: https://mcp.example.com/mcp\ncommand: /bin/server\n",
    "set url or command, not both"
)]
#[case::stdio_args_at_a_url(
    "url: https://mcp.example.com/mcp\nargs: [-v]\n",
    "args is for a stdio server"
)]
#[case::stdio_budget_at_a_url(
    "url: https://mcp.example.com/mcp\nbudget: {max_tool_calls: 1}\n",
    "budget is for a stdio server"
)]
#[case::stdio_tool_twice("command: /bin/server\ntools: [a, a]\n", "listed twice")]
#[case::plain_http("url: http://mcp.example.com/mcp\n", "http needs private: true")]
#[case::other_scheme("url: ftp://mcp.example.com/mcp\n", "ftp:// is not supported")]
#[case::other_scheme_even_private(
    "url: ws://mcp.example.com/mcp\nprivate: true\n",
    "ws:// is not supported"
)]
#[case::user_name("url: https://me@mcp.example.com/mcp\n", "user name or password")]
#[case::password("url: https://:pw@mcp.example.com/mcp\n", "user name or password")]
#[case::fragment("url: https://mcp.example.com/mcp#x\n", "fragment")]
#[case::bad_credential(
    "url: https://mcp.example.com/mcp\ncredential: {header: authorization}\n",
    "set from_env or from_file"
)]
#[case::empty_tool("url: https://mcp.example.com/mcp\ntools: [\" \"]\n", "empty")]
#[case::tool_twice("url: https://mcp.example.com/mcp\ntools: [a, a]\n", "listed twice")]
#[case::pin(
    "url: https://mcp.example.com/mcp\ntools: [{name: a, sha256: ab}]\n",
    "pins (sha256) are not supported yet"
)]
#[case::resources(
    "url: https://mcp.example.com/mcp\nresources: [\"issues://*\"]\n",
    "resources and prompts are not supported yet"
)]
#[case::prompts(
    "url: https://mcp.example.com/mcp\nprompts: [triage]\n",
    "resources and prompts are not supported yet"
)]
#[case::unknown_server_request(
    "url: https://mcp.example.com/mcp\nserver_requests: [telepathy]\n",
    "not one of sampling, elicitation, roots"
)]
#[case::server_requests(
    "url: https://mcp.example.com/mcp\nserver_requests: [sampling]\n",
    "server_requests is not supported yet"
)]
#[case::ipv6_with_credential(
    "url: http://[::1]:8080/mcp\nprivate: true\ncredential: {header: authorization, from_env: TOKEN}\n",
    "::1 is neither"
)]
#[case::underscore_host_with_credential(
    "url: https://mcp_server.example/mcp\ncredential: {header: authorization, from_env: TOKEN}\n",
    "mcp_server.example is neither"
)]
fn a_server_the_broker_cannot_relay_is_refused_clearly(#[case] yaml: &str, #[case] says: &str) {
    let err = server(yaml).validate().unwrap_err().to_string();
    assert!(err.contains(says), "{err}");
}

#[rstest]
#[case::uppercase("Issues")]
#[case::dot("is.sues")]
#[case::empty("")]
#[case::leading_dash("-issues")]
fn a_server_name_must_follow_the_agent_name_rules(#[case] name: &str) {
    let servers = McpMap::from([(name.to_string(), server("url: https://x.example/mcp\n"))]);
    let err = validate_mcp(&servers, None, &[]).unwrap_err().to_string();
    assert!(err.contains("server name"), "{err}");
}

#[rstest]
#[case::the_host("mcp.example.com", "outbound entry mcp.example.com")]
#[case::a_parent_domain("example.com", "outbound entry example.com")]
#[case::a_wildcard("\"*.example.com\"", "outbound entry *.example.com")]
#[case::a_restricted_rule(
    "{host: mcp.example.com, methods: [GET]}",
    "outbound entry mcp.example.com"
)]
fn an_mcp_host_also_in_outbound_is_refused_naming_the_entry(
    #[case] entry: &str,
    #[case] says: &str,
) {
    let outbound: Vec<OutboundEntry> =
        serde_yaml::from_str(&format!("[api.anthropic.com, {entry}]")).unwrap();
    let servers = map("issues: {url: \"https://mcp.example.com/mcp\"}\n");

    let err = validate_mcp(&servers, Some(&outbound), &[])
        .unwrap_err()
        .to_string();

    assert!(err.contains(says), "{err}");
    assert!(err.contains("server issues"), "{err}");
}

#[test]
fn an_mcp_host_outbound_does_not_cover_is_allowed() {
    let outbound: Vec<OutboundEntry> =
        serde_yaml::from_str("[=example.com, other.example.com, api.anthropic.com]").unwrap();
    let servers = map("issues: {url: \"https://mcp.example.com/mcp\"}\n");
    validate_mcp(&servers, Some(&outbound), &["10.0.0.0/8".into()]).unwrap();
}

#[rstest]
#[case::cidr("10.0.0.0/8")]
#[case::address("10.1.2.3")]
fn an_mcp_address_also_opened_by_direct_is_refused(#[case] direct: &str) {
    let servers = map("db: {url: \"http://10.1.2.3:8080/mcp\", private: true}\n");
    let err = validate_mcp(
        &servers,
        Some(&[]),
        &["192.168.0.0/16".into(), direct.into()],
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains(&format!("direct entry {direct}")), "{err}");
}

#[test]
fn a_direct_entry_that_is_not_an_address_never_covers_a_server() {
    let servers = map("db: {url: \"http://10.1.2.3:8080/mcp\", private: true}\n");
    validate_mcp(&servers, None, &["db.internal".into(), "10.1.2.4".into()]).unwrap();
}

#[test]
fn a_servers_problem_names_the_server() {
    let servers = map("issues: {url: \"http://mcp.example.com/mcp\"}\n");
    let err = validate_mcp(&servers, None, &[]).unwrap_err().to_string();
    assert!(err.starts_with("server issues: "), "{err}");
}

#[test]
fn ipv6_hosts_lose_their_brackets() {
    let url = reqwest::Url::parse("http://[::1]:8080/mcp").unwrap();
    assert_eq!(url_host(&url), "::1");
}

#[test]
fn the_grants_list_each_server_with_its_host_or_command_and_tools() {
    let servers = map(
        "issues: {url: \"https://mcp.example.com/mcp\", tools: [search, get]}\n\
         broken: {url: \"not a url\"}\n\
         files: {command: /usr/bin/files-mcp, tools: [read]}\n",
    );
    assert_eq!(
        describe(&servers),
        [
            "broken (: )",
            "files (stdio /usr/bin/files-mcp: read)",
            "issues (mcp.example.com: search, get)"
        ]
    );
}

#[test]
fn a_stdio_server_validates_without_a_url_and_never_overlaps_outbound() {
    let servers =
        map("files: {command: /usr/bin/files-mcp, outbound: [api.example.com], tools: [read]}\n");
    let outbound: Vec<OutboundEntry> = serde_yaml::from_str("[api.example.com]").unwrap();
    validate_mcp(&servers, Some(&outbound), &["10.0.0.0/8".into()]).unwrap();
    assert!(servers["files"].is_stdio());
    assert_eq!(servers["files"].validate().unwrap(), None);
}

#[test]
fn a_stdio_server_serializes_back_to_what_was_written() {
    let spec = server(
        "command: /usr/bin/files-mcp\nargs: [--root, /data]\n\
         env: {MODE: ro, TOKEN: {from_env: FILES_TOKEN}}\nimage: node:22-slim\n\
         outbound: [api.example.com]\n\
         credentials: {api.example.com: {header: x-api-key, from_env: KEY}}\n\
         budget: {max_tokens: 10}\ntools: [read]\n",
    );
    let text = serde_yaml::to_string(&spec).unwrap();
    assert_eq!(serde_yaml::from_str::<McpServerSpec>(&text).unwrap(), spec);
    assert!(!text.contains("url"), "{text}");
}
