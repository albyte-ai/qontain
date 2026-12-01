use super::*;
use rstest::rstest;

fn server(yaml: &str) -> McpServerSpec {
    serde_yaml::from_str(yaml).unwrap()
}

#[test]
fn a_principal_is_the_agent_and_server_joined_by_mcp() {
    assert_eq!(principal("researcher", "files"), "researcher.mcp.files");
}

#[rstest]
#[case::bare("command: /usr/bin/files-mcp\n")]
#[case::with_args_and_env(
    "command: /usr/bin/files-mcp\nargs: [--root, /data]\nenv: {MODE: ro, TOKEN: {from_env: T}, KEY: {from_file: /k}}\n"
)]
#[case::with_its_own_egress(
    "command: /usr/bin/files-mcp\noutbound: [api.example.com]\ncredentials: {api.example.com: {header: x-api-key, from_env: K}}\nbudget: {max_cost_usd: 1.0}\n"
)]
#[case::with_an_image("command: /usr/bin/files-mcp\nimage: node:22-slim\n")]
fn a_well_formed_stdio_server_validates(#[case] yaml: &str) {
    validate(&server(yaml)).unwrap();
}

#[rstest]
#[case::relative_command("command: npx\n", "must be the absolute path")]
#[case::nul_in_command("command: \"/bin/a\\0b\"\n", "NUL byte")]
#[case::nul_in_an_argument("command: /bin/a\nargs: [\"x\\0\"]\n", "NUL byte")]
#[case::http_credential(
    "command: /bin/a\ncredential: {header: authorization, from_env: T}\n",
    "credential is for a server at a url"
)]
#[case::private("command: /bin/a\nprivate: true\n", "private is for a server at a url")]
#[case::empty_image("command: /bin/a\nimage: \" \"\n", "image is empty")]
#[case::bad_env_name("command: /bin/a\nenv: {\"A=B\": x}\n", "is not a variable name")]
#[case::nul_in_an_env_value("command: /bin/a\nenv: {A: \"x\\0\"}\n", "env A contains a NUL byte")]
#[case::two_sources(
    "command: /bin/a\nenv: {A: {from_env: X, from_file: /f}}\n",
    "env A: set one of from_env and from_file, not both"
)]
#[case::no_source(
    "command: /bin/a\nenv: {A: {}}\n",
    "env A: set a value, from_env or from_file"
)]
#[case::bad_source_variable(
    "command: /bin/a\nenv: {A: {from_env: \"\"}}\n",
    "env A: from_env \"\" is not a variable name"
)]
#[case::empty_source_file(
    "command: /bin/a\nenv: {A: {from_file: \" \"}}\n",
    "env A: from_file is empty"
)]
#[case::credential_outside_its_outbound(
    "command: /bin/a\ncredentials: {api.example.com: {header: x-api-key, from_env: K}}\n",
    "credentials: credential for api.example.com: the host is not in the outbound allowlist"
)]
#[case::bad_budget("command: /bin/a\nbudget: {max_cost_usd: -1.0}\n", "budget: ")]
fn a_stdio_server_qontain_cannot_launch_is_refused_clearly(#[case] yaml: &str, #[case] says: &str) {
    let err = validate(&server(yaml)).unwrap_err().to_string();
    assert!(err.contains(says), "{err}");
}

#[test]
fn an_env_source_with_unknown_fields_does_not_parse() {
    let err = serde_yaml::from_str::<McpServerSpec>("command: /bin/a\nenv: {A: {from_vault: x}}\n")
        .unwrap_err()
        .to_string();
    assert!(err.contains("env"), "{err}");
}

#[rstest]
#[case::args("args: [-v]\n", Some("args"))]
#[case::env("env: {A: b}\n", Some("env"))]
#[case::image("image: node:22\n", Some("image"))]
#[case::outbound("outbound: [api.example.com]\n", Some("outbound"))]
#[case::credentials(
    "credentials: {api.example.com: {header: x-api-key, from_env: K}}\n",
    Some("credentials")
)]
#[case::budget("budget: {max_tool_calls: 3}\n", Some("budget"))]
#[case::none("tools: [a]\n", None)]
fn the_first_stdio_only_field_set_is_named(#[case] yaml: &str, #[case] field: Option<&str>) {
    assert_eq!(stdio_field_set(&server(yaml)), field);
}

#[test]
fn variables_resolve_to_values_and_secrets_read_now() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("key");
    std::fs::write(&file, "  file-secret\n").unwrap();
    let var = "QONTAIN_TEST_MCP_STDIO_RESOLVES";
    // SAFETY: the variable is this test's own; no other test reads it.
    unsafe { std::env::set_var(var, "env-secret") };
    let spec = server(&format!(
        "command: /bin/a\nenv: {{MODE: ro, FROM_ENV: {{from_env: {var}}}, FROM_FILE: {{from_file: {}}}}}\n",
        file.display()
    ));

    let env = resolve_env(&spec).unwrap();

    assert_eq!(
        env,
        ["FROM_ENV=env-secret", "FROM_FILE=file-secret", "MODE=ro"]
    );
}

#[rstest]
#[case::unset_variable(
    "{from_env: QONTAIN_TEST_MCP_STDIO_NEVER_SET}",
    "env S: environment variable QONTAIN_TEST_MCP_STDIO_NEVER_SET is not set"
)]
#[case::missing_file(
    "{from_file: /nonexistent/qontain/secret}",
    "env S: cannot read from_file /nonexistent/qontain/secret"
)]
#[case::invalid_source("{}", "env S: set a value, from_env or from_file")]
fn a_secret_that_cannot_be_read_names_its_source(#[case] source: &str, #[case] says: &str) {
    let spec = server(&format!("command: /bin/a\nenv: {{S: {source}}}\n"));
    let err = resolve_env(&spec).unwrap_err().to_string();
    assert!(err.contains(says), "{err}");
}

#[test]
fn a_secret_holding_a_nul_byte_is_refused_without_showing_it() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("key");
    std::fs::write(&file, "se\0cret").unwrap();
    let spec = server(&format!(
        "command: /bin/a\nenv: {{S: {{from_file: {}}}}}\n",
        file.display()
    ));
    let err = resolve_env(&spec).unwrap_err().to_string();
    assert!(err.contains("contains a NUL byte"), "{err}");
    assert!(!err.contains("cret"), "{err}");
}
