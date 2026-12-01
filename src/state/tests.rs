use super::*;

#[test]
fn only_positive_i32_pids_are_signalled() {
    assert_eq!(signal_target(0), None);
    assert_eq!(
        signal_target(u32::MAX),
        None,
        "would be kill(-1): every process"
    );
    assert_eq!(
        signal_target(u32::MAX - 1),
        None,
        "would be a process group"
    );
    assert_eq!(signal_target(i32::MAX as u32 + 1), None);
    assert_eq!(signal_target(42).map(|p| p.as_raw()), Some(42));
}

#[test]
fn a_process_counts_as_running_even_when_another_user_owns_it() {
    assert!(is_running(std::process::id()));
    assert!(
        is_running(1),
        "init is root's: signal 0 is refused, not ESRCH"
    );
    assert!(!is_running(0));
    assert!(!is_running(99_999_999));
}

#[test]
fn the_grants_recorded_for_inspect_are_the_specs_hosts_tools_and_mcp_servers() {
    let spec = crate::spec::AgentSpec::parse(
        r#"
name: a
version: "1"
runtime: {base: busybox}
model: none
entrypoint: a
tools: [search]
permissions:
  tools_allowed: [calc]
  network:
    outbound:
      - api.anthropic.com
      - {host: api.github.com, methods: [GET]}
  mcp:
    issues:
      url: https://[2001:db8::1]:8443/mcp
      tools: [get_issue]
    files:
      command: /usr/local/bin/files-mcp
      tools: [read_file]
"#,
    )
    .unwrap();
    assert_eq!(
        AgentGrants::of(&spec),
        AgentGrants {
            outbound: vec![
                "api.anthropic.com".into(),
                "api.github.com (restricted)".into()
            ],
            tools: vec!["search".into(), "calc".into()],
            mcp: vec![
                McpGrant {
                    name: "files".into(),
                    host: "stdio /usr/local/bin/files-mcp".into(),
                    tools: vec!["read_file".into()],
                },
                McpGrant {
                    name: "issues".into(),
                    host: "2001:db8::1".into(),
                    tools: vec!["get_issue".into()],
                },
            ],
        }
    );
}
