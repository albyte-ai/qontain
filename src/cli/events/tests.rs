use super::EventKind;
use clap::ValueEnum;

#[test]
fn kind_names_match_the_recorder() {
    for kind in EventKind::value_variants() {
        let name = kind.to_possible_value().unwrap();
        assert_eq!(name.get_name(), kind.as_str());
    }
}

#[test]
fn every_recorded_kind_can_be_filtered() {
    for recorded in qontain::state::events::EventKind::ALL {
        assert!(
            EventKind::value_variants()
                .iter()
                .any(|k| k.as_str() == recorded.as_str()),
            "--kind cannot select {recorded}"
        );
    }
}

#[test]
fn an_mcp_event_reads_as_server_method_name_and_outcome() {
    use qontain::state::events::EventKind as Recorded;
    let call = serde_json::json!({
        "server": "issues", "method": "tools/call", "name": "get_issue", "outcome": "ok",
    });
    let list = serde_json::json!({"server": "issues", "method": "tools/list", "outcome": "ok"});
    let diverged = serde_json::json!({
        "surface": "mcp", "server": "issues", "mcp_method": "tools/call", "name": "get_issue",
        "differed": "request_body",
    });
    assert_eq!(
        super::summarize(Recorded::Mcp, &call),
        "issues tools/call get_issue ok"
    );
    assert_eq!(
        super::summarize(Recorded::Mcp, &list),
        "issues tools/list ok"
    );
    assert_eq!(
        super::summarize(Recorded::ReplayDivergence, &diverged),
        "mcp issues tools/call get_issue differs from the recording (request_body)"
    );
}

#[test]
fn an_mcp_server_exit_reads_as_its_principal_and_status() {
    use qontain::state::events::EventKind as Recorded;
    let exited = serde_json::json!({
        "server": "files", "principal": "researcher.mcp.files", "exit_code": 3,
        "outcome": "backend_failed",
    });
    assert_eq!(
        super::summarize(Recorded::McpServerExited, &exited),
        "researcher.mcp.files exited (status 3); not restarted"
    );
}
