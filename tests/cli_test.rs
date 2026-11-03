use std::process::Command;

fn qontain_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_qontain"))
}

#[test]
fn cli_help_shows_all_commands() {
    let output = qontain_bin().arg("--help").output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();

    assert!(output.status.success());
    assert!(stdout.contains("build"));
    assert!(stdout.contains("run"));
    assert!(stdout.contains("compose"));
    assert!(stdout.contains("ps"));
    assert!(stdout.contains("logs"));
    assert!(stdout.contains("inspect"));
    assert!(stdout.contains("stop"));
    assert!(stdout.contains("init"));
}

#[test]
fn cli_version_prints_version() {
    let output = qontain_bin().arg("--version").output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();

    assert!(output.status.success());
    assert!(stdout.contains("qontain"));
    assert!(stdout.contains("0.1.0"));
}

#[test]
fn cli_build_help() {
    let output = qontain_bin().args(["build", "--help"]).output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();

    assert!(output.status.success());
    assert!(stdout.contains("Qontainfile"));
    assert!(stdout.contains("--tag"));
    assert!(stdout.contains("--no-cache"));
}

#[test]
fn cli_run_help() {
    let output = qontain_bin().args(["run", "--help"]).output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();

    assert!(output.status.success());
    assert!(stdout.contains("--port"));
    assert!(stdout.contains("--env"));
    assert!(stdout.contains("--budget-tokens"));
    assert!(stdout.contains("--budget-cost"));
    assert!(stdout.contains("--network"));
    assert!(stdout.contains("--detach"));
}

#[test]
fn cli_compose_help() {
    let output = qontain_bin().args(["compose", "--help"]).output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();

    assert!(output.status.success());
    assert!(stdout.contains("up"));
    assert!(stdout.contains("down"));
    assert!(stdout.contains("status"));
}

#[test]
fn cli_ps_help() {
    let output = qontain_bin().args(["ps", "--help"]).output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();

    assert!(output.status.success());
    assert!(stdout.contains("--all"));
}

#[test]
fn cli_stop_help() {
    let output = qontain_bin().args(["stop", "--help"]).output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();

    assert!(output.status.success());
    assert!(stdout.contains("--force"));
    assert!(stdout.contains("--timeout"));
}

#[test]
fn cli_inspect_help() {
    let output = qontain_bin().args(["inspect", "--help"]).output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();

    assert!(output.status.success());
    assert!(stdout.contains("--network"));
    assert!(stdout.contains("--usage"));
    assert!(stdout.contains("--tools"));
    assert!(stdout.contains("--json"));
}

#[test]
fn cli_no_args_shows_help() {
    let output = qontain_bin().output().unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();

    assert!(!output.status.success());
    assert!(stderr.contains("Usage"));
}

#[test]
fn cli_invalid_subcommand_fails() {
    let output = qontain_bin().arg("nonexistent").output().unwrap();
    assert!(!output.status.success());
}

#[test]
fn cli_init_in_temp_dir_creates_file() {
    let dir = tempfile::tempdir().unwrap();
    let output = qontain_bin()
        .arg("init")
        .current_dir(dir.path())
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(stdout.contains("Created Qontainfile.yaml"));

    let file = dir.path().join("Qontainfile.yaml");
    assert!(file.exists());

    let content = std::fs::read_to_string(&file).unwrap();
    assert!(content.contains("name:"));
    assert!(content.contains("runtime:"));
    assert!(content.contains("entrypoint:"));
}

#[test]
fn cli_init_fails_if_file_exists() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("Qontainfile.yaml"), "existing").unwrap();

    let output = qontain_bin()
        .arg("init")
        .current_dir(dir.path())
        .output()
        .unwrap();

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("already exists"));
}

#[test]
fn cli_build_nonexistent_file_fails() {
    let dir = tempfile::tempdir().unwrap();
    let output = qontain_bin()
        .args(["build", "--file", "nonexistent.yaml"])
        .current_dir(dir.path())
        .output()
        .unwrap();

    assert!(!output.status.success());
}

#[test]
fn cli_ps_returns_empty() {
    let output = qontain_bin().arg("ps").output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();

    assert!(output.status.success());
    assert!(stdout.contains("No running agents"));
}

#[test]
fn cli_run_unknown_image_says_how_to_get_it() {
    let home = tempfile::tempdir().unwrap();
    let output = qontain_bin()
        .env("HOME", home.path())
        .args(["run", "nonexistent-image:v1"])
        .output()
        .unwrap();

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("no local image nonexistent-image:v1"),
        "{stderr}"
    );
    assert!(stderr.contains("qontain pull"), "{stderr}");
}

#[test]
fn cli_build_valid_qontainfile() {
    let dir = tempfile::tempdir().unwrap();
    let qontainfile = dir.path().join("Qontainfile.yaml");
    std::fs::write(
        &qontainfile,
        r#"
name: test-agent
version: "1.0"
runtime:
  base: python:3.12
model: test-model
entrypoint: agent.py
"#,
    )
    .unwrap();

    let output = qontain_bin()
        .args(["build", "--file", "Qontainfile.yaml"])
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .current_dir(dir.path())
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(stdout.contains("Successfully built image"));
    assert!(stdout.contains("test-agent:1.0"));
}

#[test]
fn cli_build_with_custom_tag() {
    let dir = tempfile::tempdir().unwrap();
    let qontainfile = dir.path().join("Qontainfile.yaml");
    std::fs::write(
        &qontainfile,
        r#"
name: my-agent
version: "2.0"
runtime:
  base: python:3.12
model: test-model
entrypoint: main.py
"#,
    )
    .unwrap();

    let output = qontain_bin()
        .args(["build", "--file", "Qontainfile.yaml", "--tag", "custom:v99"])
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .current_dir(dir.path())
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(stdout.contains("custom:v99"));
}

#[test]
fn cli_stop_missing_agent_arg_fails() {
    let output = qontain_bin().arg("stop").output().unwrap();
    assert!(!output.status.success());
}

#[test]
fn cli_stop_nonexistent_agent_succeeds_with_mock() {
    let output = qontain_bin()
        .args(["stop", "nonexistent-agent"])
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(stdout.contains("Agent stopped"));
}

#[test]
fn cli_stop_with_force_flag() {
    let output = qontain_bin()
        .args(["stop", "--force", "some-agent"])
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .output()
        .unwrap();
    assert!(output.status.success());
}

#[test]
fn cli_stop_with_timeout_flag() {
    let output = qontain_bin()
        .args(["stop", "--timeout", "30", "some-agent"])
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .output()
        .unwrap();
    assert!(output.status.success());
}

#[test]
fn cli_logs_missing_agent_arg_fails() {
    let output = qontain_bin().arg("logs").output().unwrap();
    assert!(!output.status.success());
}

#[test]
fn cli_logs_nonexistent_agent() {
    let output = qontain_bin()
        .args(["logs", "some-agent"])
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .output()
        .unwrap();
    assert!(output.status.success());
}

#[test]
fn cli_logs_with_follow_flag() {
    let output = qontain_bin()
        .args(["logs", "--tail", "10", "some-agent"])
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .output()
        .unwrap();
    assert!(output.status.success());
}

#[test]
fn cli_logs_ports_only() {
    let output = qontain_bin()
        .args(["logs", "--ports-only", "some-agent"])
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .output()
        .unwrap();
    assert!(output.status.success());
}

#[test]
fn cli_inspect_missing_agent_arg_fails() {
    let output = qontain_bin().arg("inspect").output().unwrap();
    assert!(!output.status.success());
}

#[test]
fn cli_inspect_nonexistent_agent_errors() {
    let output = qontain_bin()
        .args(["inspect", "nonexistent"])
        .output()
        .unwrap();
    assert!(!output.status.success());
}

#[test]
fn cli_compose_up_nonexistent_file_fails() {
    let dir = tempfile::tempdir().unwrap();
    let output = qontain_bin()
        .args(["compose", "up", "--file", "missing.yaml"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(!output.status.success());
}

#[test]
fn cli_compose_up_valid_file_detached() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("qontain-compose.yaml"),
        r#"
agents:
  worker:
    image: worker:latest
    ports: ["8080:8080"]
"#,
    )
    .unwrap();

    let output = qontain_bin()
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .args([
            "compose",
            "up",
            "--detach",
            "--file",
            "qontain-compose.yaml",
        ])
        .current_dir(dir.path())
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(stdout.contains("Starting 1 agents"));
    assert!(stdout.contains("All agents started in background"));
}

#[test]
fn cli_compose_down_valid_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("compose.yaml"),
        r#"
agents:
  a:
    image: a:latest
"#,
    )
    .unwrap();

    let output = qontain_bin()
        .args(["compose", "down", "--file", "compose.yaml"])
        .current_dir(dir.path())
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(stdout.contains("All agents stopped"));
}

#[test]
fn cli_compose_status_valid_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("compose.yaml"),
        r#"
agents:
  web:
    image: web:latest
    ports: ["8080:8080"]
  api:
    build: ./api
"#,
    )
    .unwrap();

    let output = qontain_bin()
        .args(["compose", "status", "--file", "compose.yaml"])
        .current_dir(dir.path())
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(stdout.contains("AGENT"));
    assert!(stdout.contains("STATUS"));
}

#[test]
fn cli_run_with_file_flag() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("agent.yaml"),
        r#"
name: test-agent
version: "1.0"
runtime:
  base: python:3.12
model: test-model
entrypoint: agent.py
"#,
    )
    .unwrap();

    let output = qontain_bin()
        .args(["run", "--file", "agent.yaml", "--detach", "test-agent:v1"])
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .current_dir(dir.path())
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(stdout.contains("Agent started in background"));
}

#[test]
fn cli_run_with_port_and_env() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("agent.yaml"),
        r#"
name: my-agent
version: "1.0"
runtime:
  base: python:3.12
model: test-model
entrypoint: agent.py
"#,
    )
    .unwrap();

    let output = qontain_bin()
        .args([
            "run",
            "--file",
            "agent.yaml",
            "--detach",
            "--port",
            "8080:8080",
            "--env",
            "MODE=test",
            "--name",
            "custom-name",
            "my-agent:v1",
        ])
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .current_dir(dir.path())
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(stdout.contains("custom-name"));
}

// Tests using QONTAIN_MOCK_RUNTIME to exercise display paths

#[test]
fn cli_ps_with_mock_runtime_shows_agents() {
    let output = qontain_bin()
        .arg("ps")
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(stdout.contains("ID"));
    assert!(stdout.contains("NAME"));
    assert!(stdout.contains("mock-researcher"));
    assert!(stdout.contains("running"));
    assert!(stdout.contains("8080:8080"));
}

#[test]
fn cli_inspect_with_mock_runtime_shows_details() {
    let output = qontain_bin()
        .args(["inspect", "mock-researcher"])
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(stdout.contains("Agent: mock-researcher"));
    assert!(stdout.contains("Status: running"));
    assert!(stdout.contains("=== Network ==="));
    assert!(stdout.contains("Bytes In: 4096"));
    assert!(stdout.contains("=== Usage ==="));
    assert!(stdout.contains("Tokens Used: 5000"));
    assert!(stdout.contains("=== Tool Calls ==="));
    assert!(stdout.contains("web-search"));
}

#[test]
fn cli_inspect_with_mock_json_output() {
    let output = qontain_bin()
        .args(["inspect", "--json", "mock-researcher"])
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    // Should be valid JSON
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["name"], "mock-researcher");
    assert_eq!(parsed["token_usage"]["total_tokens"], 5000);
}

#[test]
fn cli_inspect_with_mock_network_only() {
    let output = qontain_bin()
        .args(["inspect", "--network", "mock-researcher"])
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(stdout.contains("=== Network ==="));
    assert!(!stdout.contains("=== Usage ==="));
    assert!(!stdout.contains("=== Tool Calls ==="));
}

#[test]
fn cli_inspect_with_mock_usage_only() {
    let output = qontain_bin()
        .args(["inspect", "--usage", "mock-researcher"])
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(!stdout.contains("=== Network ==="));
    assert!(stdout.contains("=== Usage ==="));
    assert!(!stdout.contains("=== Tool Calls ==="));
}

#[test]
fn cli_inspect_with_mock_tools_only() {
    let output = qontain_bin()
        .args(["inspect", "--tools", "mock-researcher"])
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(!stdout.contains("=== Network ==="));
    assert!(!stdout.contains("=== Usage ==="));
    assert!(stdout.contains("=== Tool Calls ==="));
}

#[test]
fn cli_run_with_mock_runtime_non_detach() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("agent.yaml"),
        r#"
name: test-agent
version: "1.0"
runtime:
  base: python:3.12
model: test-model
entrypoint: agent.py
"#,
    )
    .unwrap();

    let output = qontain_bin()
        .args(["run", "--file", "agent.yaml", "test-agent:v1"])
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .current_dir(dir.path())
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    // MockRuntime.attach() returns immediately, so non-detach works
    assert!(stdout.contains("Agent running:"));
}
