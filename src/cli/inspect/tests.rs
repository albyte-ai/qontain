use super::*;
use qontain::state::McpGrant;
use rstest::rstest;

fn server(name: &str, tools: &[&str]) -> McpGrant {
    McpGrant {
        name: name.into(),
        host: "mcp.example.com".into(),
        tools: tools.iter().map(|t| t.to_string()).collect(),
    }
}

#[rstest]
#[case::nothing_granted(AgentGrants::default(), &["Outbound: (none)", "MCP servers: (none)"])]
#[case::one_line_per_server(
    AgentGrants {
        outbound: vec!["api.anthropic.com".into()],
        tools: vec![],
        mcp: vec![server("issues", &["get_issue", "search_issues"]), server("docs", &[])],
    },
    &[
        "Outbound: api.anthropic.com",
        "MCP server issues (mcp.example.com): get_issue, search_issues",
        "MCP server docs (mcp.example.com): (none)",
    ],
)]
fn the_network_section_lists_outbound_hosts_and_each_mcp_server_with_its_tools(
    #[case] grants: AgentGrants,
    #[case] expected: &[&str],
) {
    assert_eq!(network_grant_lines(&grants), expected);
}

#[test]
fn control_characters_in_granted_names_are_not_printed() {
    let lines = network_grant_lines(&AgentGrants {
        mcp: vec![server("a\u{1b}[2Jb", &["t\u{7}"])],
        ..AgentGrants::default()
    });
    assert!(
        !lines[1].contains('\u{1b}') && !lines[1].contains('\u{7}'),
        "{lines:?}"
    );
}
