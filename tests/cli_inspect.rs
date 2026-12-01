//! `qontain inspect`: an agent's ports, grants, metered usage, budget and
//! tool calls, from the runtime and qontain's own records.

mod common;

use common::{Sandbox, fails, ok, usage_error};

/// Usage and a run with tool calls recorded for `mock-researcher`, plus a
/// tool call of another agent that must not be shown.
fn seed_inspect_records(s: &Sandbox) {
    s.write_state(
        "usage.json",
        r#"{"agents":{"mock-researcher":{"prompt_tokens":3000,"completion_tokens":2000,"cost_usd":0.25,"requests":4,"bytes_in":4096,"bytes_out":2048,"tool_calls":1}}}"#,
    );
    s.write_events(
        "run-insp",
        &[
            r#"{"seq":0,"ts_ms":1,"kind":"tool_call","agent":"mock-researcher","detail":{"tool":"web-search","outcome":"ok"}}"#,
            r#"{"seq":1,"ts_ms":2,"kind":"tool_call","agent":"other","detail":{"tool":"not-mine","outcome":"ok"}}"#,
        ],
    );
}

#[test]
fn inspect_needs_an_agent_that_exists() {
    let s = Sandbox::new();
    assert!(usage_error(s.cmd().arg("inspect")).contains("<AGENT>"));
    fails(s.cmd().args(["inspect", "nonexistent"]));
}

#[test]
fn inspect_shows_recorded_usage_and_only_this_agents_tool_calls() {
    let s = Sandbox::new();
    seed_inspect_records(&s);
    let stdout = ok(s.mock().args(["inspect", "mock-researcher"]));
    for line in [
        "Agent: mock-researcher",
        "Status: running",
        "=== Network ===",
        "Bytes in (via broker): 4096",
        "=== Usage ===",
        "Tokens used: 5000",
        "=== Tool calls (run run-insp) ===",
        "web-search -> ok",
    ] {
        assert!(stdout.contains(line), "{line}: {stdout}");
    }
    assert!(!stdout.contains("Connections"), "no fabricated count");
    assert!(
        !stdout.contains("Budget remaining"),
        "no budget is known, so none is shown: {stdout}"
    );
    assert!(!stdout.contains("not-mine"), "{stdout}");
}

#[test]
fn without_records_inspect_shows_zero_usage_and_no_tool_calls() {
    let s = Sandbox::new();
    let stdout = ok(s.mock().args(["inspect", "mock-researcher"]));
    assert!(stdout.contains("Tokens used: 0"), "{stdout}");
    assert!(stdout.contains("(none recorded)"), "{stdout}");
}

#[test]
fn inspect_json_has_usage_run_and_tool_calls() {
    let s = Sandbox::new();
    seed_inspect_records(&s);
    let stdout = ok(s.mock().args(["inspect", "--json", "mock-researcher"]));
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["name"], "mock-researcher");
    assert_eq!(parsed["usage"]["total_tokens"], 5000);
    assert_eq!(parsed["run_id"], "run-insp");
    assert_eq!(parsed["tool_calls"][0]["tool"], "web-search");
    assert_eq!(parsed["tool_calls"].as_array().unwrap().len(), 1);
    assert!(parsed["budget"].is_null());
}

#[test]
fn a_section_flag_shows_only_that_section() {
    let s = Sandbox::new();
    for (flag, shown) in [
        ("--network", "=== Network ==="),
        ("--usage", "=== Usage ==="),
        ("--tools", "=== Tool calls"),
    ] {
        let stdout = ok(s.mock().args(["inspect", flag, "mock-researcher"]));
        for section in ["=== Network ===", "=== Usage ===", "=== Tool calls"] {
            assert_eq!(
                stdout.contains(section),
                section == shown,
                "{flag}: {stdout}"
            );
        }
    }
}

#[test]
fn inspect_lists_the_outbound_hosts_tools_and_mcp_servers_the_agent_was_granted() {
    let s = Sandbox::new();
    let stdout = ok(s.mock().args(["inspect", "mock-researcher"]));
    for line in [
        "Outbound: api.anthropic.com, api.github.com (restricted)",
        "MCP server issues (mcp.example.com): search_issues, get_issue",
        "Allowed tools: web-search",
    ] {
        assert!(stdout.contains(line), "{line}: {stdout}");
    }
    let json = ok(s.mock().args(["inspect", "--json", "mock-researcher"]));
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(
        parsed["grants"]["mcp"][0],
        serde_json::json!({
            "name": "issues",
            "host": "mcp.example.com",
            "tools": ["search_issues", "get_issue"],
        })
    );
}
