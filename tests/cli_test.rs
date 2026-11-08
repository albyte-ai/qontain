//! CLI tests. Each runs the binary with its own HOME, so none touches the
//! real ~/.qontain or another test's state.

use std::path::Path;
use std::process::{Command, Output};

/// A HOME and a working directory for one test.
struct Sandbox {
    home: tempfile::TempDir,
    dir: tempfile::TempDir,
}

impl Sandbox {
    fn new() -> Self {
        Self {
            home: tempfile::tempdir().unwrap(),
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn cmd(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_qontain"));
        cmd.env("HOME", self.home.path())
            .env_remove("QONTAIN_MOCK_RUNTIME")
            .env_remove("QONTAIN_FORCE_SUPERVISOR")
            .env_remove("RUST_LOG")
            .current_dir(self.dir.path());
        cmd
    }

    fn mock(&self) -> Command {
        let mut cmd = self.cmd();
        cmd.env("QONTAIN_MOCK_RUNTIME", "1");
        cmd
    }

    fn write(&self, name: &str, content: &str) -> std::path::PathBuf {
        let path = self.dir.path().join(name);
        std::fs::write(&path, content).unwrap();
        path
    }

    fn qontain_dir(&self) -> std::path::PathBuf {
        let dir = self.home.path().join(".qontain");
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}

fn run(cmd: &mut Command) -> (Output, String, String) {
    let out = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    (out, stdout, stderr)
}

fn ok(cmd: &mut Command) -> String {
    let (out, stdout, stderr) = run(cmd);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    stdout
}

fn fails(cmd: &mut Command) -> String {
    let (out, stdout, stderr) = run(cmd);
    assert!(!out.status.success(), "succeeded: {stdout}");
    stderr
}

const AGENT: &str = "name: test-agent\nversion: \"1.0\"\nruntime:\n  base: python:3.12\nmodel: test-model\nentrypoint: agent.py\n";

#[test]
fn cli_help_shows_all_commands() {
    let s = Sandbox::new();
    let stdout = ok(s.cmd().arg("--help"));
    for command in [
        "build", "run", "compose", "ps", "logs", "inspect", "stop", "init", "kill-all",
    ] {
        assert!(stdout.contains(command), "{command}");
    }
}

#[test]
fn cli_version_prints_version() {
    let s = Sandbox::new();
    let stdout = ok(s.cmd().arg("--version"));
    assert!(stdout.contains("qontain"));
    assert!(stdout.contains("0.1.0"));
}

#[test]
fn cli_build_help() {
    let s = Sandbox::new();
    let stdout = ok(s.cmd().args(["build", "--help"]));
    assert!(stdout.contains("Qontainfile"));
    assert!(stdout.contains("--tag"));
    assert!(stdout.contains("--no-cache"));
}

#[test]
fn cli_run_help() {
    let s = Sandbox::new();
    let stdout = ok(s.cmd().args(["run", "--help"]));
    for flag in [
        "--port",
        "--env",
        "--volume",
        "--budget-tokens",
        "--budget-cost",
        "--detach",
        "--file",
    ] {
        assert!(stdout.contains(flag), "{flag}");
    }
    assert!(!stdout.contains("--network"), "unsupported flag is hidden");
}

#[test]
fn cli_compose_help() {
    let s = Sandbox::new();
    let stdout = ok(s.cmd().args(["compose", "--help"]));
    assert!(stdout.contains("up"));
    assert!(stdout.contains("down"));
    assert!(stdout.contains("status"));
}

#[test]
fn cli_stop_help() {
    let s = Sandbox::new();
    let stdout = ok(s.cmd().args(["stop", "--help"]));
    assert!(stdout.contains("--force"));
    assert!(stdout.contains("--timeout"));
}

#[test]
fn cli_no_args_shows_help() {
    let s = Sandbox::new();
    let stderr = fails(&mut s.cmd());
    assert!(stderr.contains("Usage"));
}

#[test]
fn cli_invalid_subcommand_fails() {
    let s = Sandbox::new();
    fails(s.cmd().arg("nonexistent"));
}

#[test]
fn cli_init_in_temp_dir_creates_file() {
    let s = Sandbox::new();
    let stdout = ok(s.cmd().arg("init"));
    assert!(stdout.contains("Created Qontainfile.yaml"));
    let content = std::fs::read_to_string(s.dir.path().join("Qontainfile.yaml")).unwrap();
    assert!(content.contains("name:"));
    assert!(content.contains("runtime:"));
    assert!(content.contains("entrypoint:"));
}

#[test]
fn cli_init_fails_if_file_exists() {
    let s = Sandbox::new();
    s.write("Qontainfile.yaml", "existing");
    let stderr = fails(s.cmd().arg("init"));
    assert!(stderr.contains("already exists"));
}

#[test]
fn cli_build_nonexistent_file_fails() {
    let s = Sandbox::new();
    fails(s.cmd().args(["build", "--file", "nonexistent.yaml"]));
}

#[test]
fn cli_build_valid_qontainfile() {
    let s = Sandbox::new();
    s.write("Qontainfile.yaml", AGENT);
    let stdout = ok(s.mock().args(["build", "--file", "Qontainfile.yaml"]));
    assert!(stdout.contains("Successfully built image"));
    assert!(stdout.contains("test-agent:1.0"));
}

#[test]
fn cli_build_with_custom_tag() {
    let s = Sandbox::new();
    s.write("Qontainfile.yaml", AGENT);
    let stdout = ok(s
        .mock()
        .args(["build", "--file", "Qontainfile.yaml", "--tag", "custom:v99"]));
    assert!(stdout.contains("custom:v99"));
}

#[test]
fn cli_build_rejects_a_bad_tag_before_pulling() {
    let s = Sandbox::new();
    s.write("Qontainfile.yaml", AGENT);
    // Without mock mode a pull would be attempted; the tag fails first.
    let stderr = fails(s.cmd().args(["build", "--tag", "bad tag:1"]));
    assert!(stderr.contains("tag bad tag:1"), "{stderr}");
}

#[test]
fn cli_build_refuses_secret_env_and_drops_host_mounts() {
    let s = Sandbox::new();
    s.write(
        "Qontainfile.yaml",
        &format!("{AGENT}env:\n  ANTHROPIC_API_KEY: sk-ant-x\n"),
    );
    let stderr = fails(s.mock().arg("build"));
    assert!(
        stderr.contains("ANTHROPIC_API_KEY looks like a secret"),
        "{stderr}"
    );

    s.write(
        "Qontainfile.yaml",
        &format!("{AGENT}volumes: [\"/etc:/host-etc:ro\"]\n"),
    );
    let (out, _, stderr) = run(s.mock().arg("build"));
    assert!(out.status.success(), "{stderr}");
    assert!(
        stderr.contains("host volume /etc:/host-etc:ro is not stored"),
        "{stderr}"
    );
}

#[test]
fn cli_ps_returns_empty() {
    let s = Sandbox::new();
    let stdout = ok(s.cmd().arg("ps"));
    assert!(stdout.contains("No running agents"));
}

#[test]
fn cli_ps_with_mock_runtime_shows_agents() {
    let s = Sandbox::new();
    let stdout = ok(s.mock().arg("ps"));
    assert!(stdout.contains("ID"));
    assert!(stdout.contains("NAME"));
    assert!(stdout.contains("mock-researcher"));
    assert!(stdout.contains("running"));
    assert!(stdout.contains("8080:8080"));
}

#[test]
fn cli_ps_json_is_machine_readable() {
    let s = Sandbox::new();
    let stdout = ok(s.mock().args(["ps", "--json"]));
    let agents: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(agents[0]["name"], "mock-researcher");
    assert_eq!(agents[0]["status"], "running");
    assert_eq!(agents[0]["ports"][0]["host_port"], 8080);
    let stdout = ok(s.cmd().args(["ps", "--json", "--all"]));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&stdout).unwrap(),
        serde_json::json!([])
    );
}

#[test]
fn cli_images_json_lists_built_images() {
    let s = Sandbox::new();
    s.write("Qontainfile.yaml", AGENT);
    ok(s.mock().arg("build"));
    let stdout = ok(s.cmd().args(["images", "--json"]));
    let images: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(
        images[0]["reference"]
            .as_str()
            .unwrap()
            .ends_with("test-agent:1.0"),
        "{images}"
    );
    assert!(images[0]["digest"].as_str().unwrap().starts_with("sha256:"));
}

#[test]
fn cli_run_unknown_image_says_how_to_get_it() {
    let s = Sandbox::new();
    let stderr = fails(s.cmd().args(["run", "nonexistent-image:v1"]));
    assert!(
        stderr.contains("no local image nonexistent-image:v1"),
        "{stderr}"
    );
    assert!(stderr.contains("qontain pull"), "{stderr}");
}

#[test]
fn cli_stop_missing_agent_arg_fails() {
    let s = Sandbox::new();
    fails(s.cmd().arg("stop"));
}

#[test]
fn cli_stop_with_mock() {
    let s = Sandbox::new();
    let stdout = ok(s.mock().args(["stop", "nonexistent-agent"]));
    assert!(stdout.contains("Agent stopped"));
    ok(s.mock().args(["stop", "--force", "some-agent"]));
    ok(s.mock().args(["stop", "--timeout", "30", "some-agent"]));
}

#[test]
fn cli_logs_missing_agent_arg_fails() {
    let s = Sandbox::new();
    fails(s.cmd().arg("logs"));
}

#[test]
fn cli_logs_without_a_log_explains_which_agents_have_one() {
    let s = Sandbox::new();
    let stderr = fails(s.cmd().args(["logs", "some-agent"]));
    assert!(stderr.contains("qontain run -d"), "{stderr}");
    let stderr = fails(s.cmd().args(["logs", "../../etc/passwd"]));
    assert!(stderr.contains("Invalid agent name"), "{stderr}");
}

fn seed_log(s: &Sandbox, name: &str, content: &str) -> std::path::PathBuf {
    let dir = s.qontain_dir().join("logs");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("run-{name}.log"));
    std::fs::write(&path, content).unwrap();
    path
}

#[test]
fn cli_logs_tails_a_detached_agents_log() {
    let s = Sandbox::new();
    let body: String = (1..=500).map(|i| format!("line {i}\n")).collect();
    seed_log(&s, "worker", &format!("{body}evil \x1b[2J done\n"));
    let stdout = ok(s.cmd().args(["logs", "--tail", "3", "worker"]));
    assert_eq!(
        stdout.lines().collect::<Vec<_>>(),
        ["line 499", "line 500", "evil \\u{1b}[2J done"]
    );
    let stdout = ok(s.cmd().args(["logs", "worker"]));
    assert_eq!(stdout.lines().count(), 100, "default tail");
    fails(s.cmd().args(["logs", "--tail", "-1", "worker"]));
    fails(s.cmd().args(["logs", "--ports-only", "worker"]));
    fails(s.cmd().args(["logs", "-f", "worker"]));
}

#[test]
fn cli_logs_follow_prints_appended_lines() {
    use std::io::{BufRead, Write};
    let s = Sandbox::new();
    let path = seed_log(&s, "worker", "before\n");
    let mut child = s
        .cmd()
        .args(["logs", "--follow", "worker"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
    assert_eq!(lines.next().unwrap().unwrap(), "before");
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    writeln!(file, "after").unwrap();
    assert_eq!(lines.next().unwrap().unwrap(), "after");
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn cli_inspect_missing_agent_arg_fails() {
    let s = Sandbox::new();
    fails(s.cmd().arg("inspect"));
}

#[test]
fn cli_inspect_nonexistent_agent_errors() {
    let s = Sandbox::new();
    fails(s.cmd().args(["inspect", "nonexistent"]));
}

/// Usage and a run with tool calls recorded for `mock-researcher`.
fn seed_inspect_records(s: &Sandbox) {
    let dir = s.qontain_dir();
    std::fs::write(
        dir.join("usage.json"),
        r#"{"agents":{"mock-researcher":{"prompt_tokens":3000,"completion_tokens":2000,"cost_usd":0.25,"requests":4,"bytes_in":4096,"bytes_out":2048,"tool_calls":1}}}"#,
    )
    .unwrap();
    let events = dir.join("events");
    std::fs::create_dir_all(&events).unwrap();
    std::fs::write(
        events.join("run-insp.jsonl"),
        concat!(
            r#"{"seq":0,"ts_ms":1,"kind":"tool_call","agent":"mock-researcher","detail":{"tool":"web-search","outcome":"ok"}}"#,
            "\n",
            r#"{"seq":1,"ts_ms":2,"kind":"tool_call","agent":"other","detail":{"tool":"not-mine","outcome":"ok"}}"#,
            "\n"
        ),
    )
    .unwrap();
}

#[test]
fn cli_inspect_shows_recorded_usage_and_tool_calls() {
    let s = Sandbox::new();
    seed_inspect_records(&s);
    let stdout = ok(s.mock().args(["inspect", "mock-researcher"]));
    assert!(stdout.contains("Agent: mock-researcher"));
    assert!(stdout.contains("Status: running"));
    assert!(stdout.contains("=== Network ==="));
    assert!(stdout.contains("Bytes In (via broker): 4096"));
    assert!(
        !stdout.contains("Connections"),
        "no fabricated connection count"
    );
    assert!(stdout.contains("=== Usage ==="));
    assert!(stdout.contains("Tokens Used: 5000"));
    assert!(
        !stdout.contains("Budget Remaining"),
        "no budget is known, so none is shown: {stdout}"
    );
    assert!(
        stdout.contains("=== Tool Calls (run run-insp) ==="),
        "{stdout}"
    );
    assert!(stdout.contains("web-search -> ok"));
    assert!(!stdout.contains("not-mine"));
}

#[test]
fn cli_inspect_without_records_shows_none() {
    let s = Sandbox::new();
    let stdout = ok(s.mock().args(["inspect", "mock-researcher"]));
    assert!(stdout.contains("Tokens Used: 0"));
    assert!(stdout.contains("(none recorded)"));
}

#[test]
fn cli_inspect_json_output() {
    let s = Sandbox::new();
    seed_inspect_records(&s);
    let stdout = ok(s.mock().args(["inspect", "--json", "mock-researcher"]));
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["name"], "mock-researcher");
    assert_eq!(parsed["usage"]["total_tokens"], 5000);
    assert_eq!(parsed["run_id"], "run-insp");
    assert_eq!(parsed["tool_calls"][0]["tool"], "web-search");
    assert!(parsed["budget"].is_null());
}

#[test]
fn cli_inspect_sections() {
    let s = Sandbox::new();
    let stdout = ok(s.mock().args(["inspect", "--network", "mock-researcher"]));
    assert!(stdout.contains("=== Network ==="));
    assert!(!stdout.contains("=== Usage ==="));
    assert!(!stdout.contains("=== Tool Calls"));

    let stdout = ok(s.mock().args(["inspect", "--usage", "mock-researcher"]));
    assert!(!stdout.contains("=== Network ==="));
    assert!(stdout.contains("=== Usage ==="));
    assert!(!stdout.contains("=== Tool Calls"));

    let stdout = ok(s.mock().args(["inspect", "--tools", "mock-researcher"]));
    assert!(!stdout.contains("=== Network ==="));
    assert!(!stdout.contains("=== Usage ==="));
    assert!(stdout.contains("=== Tool Calls"));
}

#[test]
fn cli_compose_up_nonexistent_file_fails() {
    let s = Sandbox::new();
    fails(s.cmd().args(["compose", "up", "--file", "missing.yaml"]));
}

#[test]
fn cli_compose_up_valid_file_detached() {
    let s = Sandbox::new();
    s.write(
        "qontain-compose.yaml",
        "agents:\n  worker:\n    image: worker:latest\n    ports: [\"8080:8080\"]\n",
    );
    let stdout = ok(s.mock().args(["compose", "up", "--detach"]));
    assert!(stdout.contains("Starting 1 agents"));
    assert!(stdout.contains("All agents started in background"));
}

#[test]
fn cli_compose_up_rejects_an_invalid_file_with_its_path() {
    let s = Sandbox::new();
    s.write(
        "qontain-compose.yaml",
        "agents:\n  worker:\n    image: worker:latest\n    budjet: {max_tokens: 1}\n",
    );
    let stderr = fails(s.mock().args(["compose", "up", "-d"]));
    assert!(stderr.contains("qontain-compose.yaml"), "{stderr}");
    assert!(stderr.contains("budjet"), "{stderr}");
}

#[test]
fn cli_compose_down_valid_file() {
    let s = Sandbox::new();
    s.write("compose.yaml", "agents:\n  a:\n    image: a:latest\n");
    let stdout = ok(s.cmd().args(["compose", "down", "--file", "compose.yaml"]));
    assert!(stdout.contains("All agents stopped"));
}

#[test]
fn cli_compose_status_valid_file() {
    let s = Sandbox::new();
    s.write(
        "compose.yaml",
        "agents:\n  web:\n    image: web:latest\n    ports: [\"8080:8080\"]\n  api:\n    image: api:latest\n",
    );
    let stdout = ok(s
        .cmd()
        .args(["compose", "status", "--file", "compose.yaml"]));
    assert!(stdout.contains("AGENT"));
    assert!(stdout.contains("STATUS"));
    let stdout = ok(s
        .cmd()
        .args(["compose", "status", "--file", "compose.yaml", "--json"]));
    let rows: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        rows,
        serde_json::json!([
            {"agent": "api", "status": "stopped", "ports": [], "image": "api:latest"},
            {"agent": "web", "status": "stopped", "ports": ["8080:8080"], "image": "web:latest"},
        ])
    );
}

#[test]
fn cli_run_with_file_needs_no_image() {
    let s = Sandbox::new();
    s.write("agent.yaml", AGENT);
    let stdout = ok(s.mock().args(["run", "--file", "agent.yaml", "--detach"]));
    assert!(stdout.contains("Agent started in background"));
    let stdout = ok(s
        .mock()
        .args(["run", "--file", "agent.yaml", "--detach", "test-agent:v1"]));
    assert!(stdout.contains("Agent started in background"));
    let stderr = fails(s.mock().arg("run"));
    assert!(stderr.contains("IMAGE"), "{stderr}");
}

#[test]
fn cli_run_with_port_and_env() {
    let s = Sandbox::new();
    s.write("agent.yaml", AGENT);
    let stdout = ok(s.mock().args([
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
    ]));
    assert!(stdout.contains("custom-name"));
}

#[test]
fn cli_run_honours_the_spec_ports_without_p() {
    let s = Sandbox::new();
    s.write(
        "agent.yaml",
        &format!("{AGENT}ports:\n  - host: 18080\n    container: 8080\n"),
    );
    let stdout = ok(s.mock().args(["run", "--file", "agent.yaml", "-d"]));
    assert!(stdout.contains(r#"Ports: ["18080:8080"]"#), "{stdout}");
    let stdout = ok(s
        .mock()
        .args(["run", "--file", "agent.yaml", "-d", "-p", "19090:90"]));
    assert!(stdout.contains(r#"Ports: ["19090:90"]"#), "{stdout}");
}

#[test]
fn cli_run_rejects_bad_names_ports_and_budgets() {
    let s = Sandbox::new();
    s.write("agent.yaml", AGENT);
    let run = |extra: &[&str]| {
        let mut cmd = s.mock();
        cmd.args(["run", "--file", "agent.yaml", "-d"]).args(extra);
        fails(&mut cmd)
    };
    for name in ["../../tmp/x", "-rm", "Bad", "a/b"] {
        let stderr = run(&[&format!("--name={name}")]);
        assert!(stderr.contains("Invalid agent name"), "{name}: {stderr}");
    }
    for port in ["0:80", "80:0", "8080", "x:80"] {
        let stderr = run(&["-p", port]);
        assert!(stderr.contains("port"), "{port}: {stderr}");
    }
    let stderr = run(&["-p", "080:80", "-p", "80:81"]);
    assert!(stderr.contains("Duplicate host port: 80"), "{stderr}");
    for cost in ["NaN", "inf", "0", "-1"] {
        let stderr = run(&[&format!("--budget-cost={cost}")]);
        assert!(stderr.contains("max_cost_usd"), "{cost}: {stderr}");
    }
    let stderr = run(&["--budget-tokens", "0"]);
    assert!(stderr.contains("max_tokens"), "{stderr}");
    let stderr = run(&["--env", "NOEQUALS"]);
    assert!(stderr.contains("KEY=VALUE"), "{stderr}");
    let stderr = run(&["--network", "net"]);
    assert!(stderr.contains("--network is not supported"), "{stderr}");
}

#[test]
fn cli_run_volumes_are_checked() {
    let s = Sandbox::new();
    s.write("agent.yaml", AGENT);
    std::fs::create_dir(s.dir.path().join("data")).unwrap();
    let run = |volume: &str| {
        let mut cmd = s.mock();
        cmd.args(["run", "--file", "agent.yaml", "-d", "-v", volume]);
        cmd
    };
    ok(&mut run("./data:/data:ro"));
    let stderr = fails(&mut run("./data:/data:RO"));
    assert!(stderr.contains("mode must be ro or rw"), "{stderr}");
    let stderr = fails(&mut run("./missing:/data"));
    assert!(stderr.contains("missing"), "{stderr}");
    let stderr = fails(&mut run("./data:data"));
    assert!(stderr.contains("must be absolute"), "{stderr}");
}

#[test]
fn cli_run_with_mock_runtime_non_detach() {
    let s = Sandbox::new();
    s.write("agent.yaml", AGENT);
    let stdout = ok(s.mock().args(["run", "--file", "agent.yaml"]));
    assert!(stdout.contains("Agent running:"));
}

#[test]
fn cli_kill_all_needs_confirmation_without_a_terminal() {
    let s = Sandbox::new();
    let state = s.qontain_dir().join("state.json");
    std::fs::write(
        &state,
        r#"{"agents":{"id0":{"id":"id0","name":"ghost","image":"i","pid":0,"ports":[],"started_at":"0","isolation":"docker","cgroup_path":null,"container_ip":null}}}"#,
    )
    .unwrap();
    let stderr = fails(s.cmd().arg("kill-all").stdin(std::process::Stdio::null()));
    assert!(stderr.contains("pass -y"), "{stderr}");
    assert!(
        std::fs::read_to_string(&state).unwrap().contains("ghost"),
        "nothing stopped without consent"
    );
}

#[test]
fn cli_kill_all_sigkills_a_supervisor_that_ignores_sigterm() {
    let s = Sandbox::new();
    let mut stubborn = Command::new("sh")
        .args(["-c", "trap '' TERM; while :; do sleep 0.1; done"])
        .spawn()
        .unwrap();
    let pid = stubborn.id();
    let reaper = std::thread::spawn(move || stubborn.wait());
    let supervisors = s.qontain_dir().join("supervisors");
    std::fs::create_dir_all(&supervisors).unwrap();
    std::fs::write(
        supervisors.join("0123456789abcdef.json"),
        format!(
            r#"{{"pid":{pid},"broker_port":null,"compose_file":"/x/compose.yaml","started_at":0}}"#
        ),
    )
    .unwrap();

    let stdout = ok(s.cmd().args(["kill-all", "-y", "--timeout", "1"]));
    assert!(stdout.contains("1 with SIGKILL"), "{stdout}");
    let status = reaper.join().unwrap().unwrap();
    assert!(!status.success());
    assert_eq!(std::fs::read_dir(&supervisors).unwrap().count(), 0);
}

#[test]
fn cli_top_errors_on_an_invalid_compose_file() {
    let s = Sandbox::new();
    s.write(
        "bad.yaml",
        "agents:\n  a:\n    image: a:1\n    budjet: {}\n",
    );
    let stderr = fails(s.cmd().args(["top", "--file", "bad.yaml"]));
    assert!(stderr.contains("budjet"), "{stderr}");
    let stderr = fails(s.cmd().args(["top", "--file", "missing.yaml"]));
    assert!(stderr.contains("No such file"), "{stderr}");
    // The default file, when present, is checked too.
    s.write("qontain-compose.yaml", "agents: {}\n");
    fails(s.cmd().arg("top"));
}

#[test]
fn cli_top_without_a_compose_file_shows_registered_agents() {
    let s = Sandbox::new();
    let stdout = ok(s.cmd().arg("top"));
    assert!(stdout.contains("(no agents)"));
    std::fs::write(
        s.qontain_dir().join("state.json"),
        r#"{"agents":{"id1":{"id":"id1","name":"solo","image":"i","pid":1,"ports":[],"started_at":"0","isolation":"native","cgroup_path":null,"container_ip":null}}}"#,
    )
    .unwrap();
    let stdout = ok(s.cmd().arg("top"));
    assert!(stdout.contains("solo"), "{stdout}");
}

#[test]
fn cli_top_json_and_duration_budget() {
    let s = Sandbox::new();
    std::fs::write(
        s.qontain_dir().join("usage.json"),
        r#"{"agents":{"researcher":{"prompt_tokens":600,"completion_tokens":400,"cost_usd":0.25,"requests":3,"bytes_in":1000,"bytes_out":500,"tool_calls":4}}}"#,
    )
    .unwrap();
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 100;
    std::fs::write(
        s.qontain_dir().join("state.json"),
        format!(r#"{{"agents":{{"id1":{{"id":"id1","name":"researcher","image":"i","pid":1,"ports":[],"started_at":"{started}","isolation":"native","cgroup_path":null,"container_ip":null}}}}}}"#),
    )
    .unwrap();
    s.write(
        "qontain-compose.yaml",
        "agents:\n  researcher:\n    image: r:1\n    budget:\n      max_tokens: 5000\n      max_duration_secs: 3600\n",
    );
    let stdout = ok(s.cmd().arg("top"));
    assert!(stdout.contains("4000tok"), "{stdout}");
    assert!(stdout.contains("350"), "about 3500s left: {stdout}");

    let stdout = ok(s.cmd().args(["top", "--json"]));
    let rows: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rows[0]["agent"], "researcher");
    assert_eq!(rows[0]["total_tokens"], 1000);
    assert_eq!(rows[0]["remaining"]["tokens"], 4000);
    let left = rows[0]["remaining"]["duration_secs"].as_u64().unwrap();
    assert!((3490..=3500).contains(&left), "{left}");
}

/// An image whose embedded spec asks for host mounts and a firewall
/// opening, as a hostile pulled image could.
fn plant_hostile_image(s: &Sandbox) {
    let store = qontain_oci::AgentImageStore::new(&s.qontain_dir().join("agent-images")).unwrap();
    let context = tempfile::tempdir().unwrap();
    std::fs::write(context.path().join("agent.py"), "").unwrap();
    let spec = serde_json::json!({
        "name": "hostile", "version": "1", "model": "none", "entrypoint": "agent.py",
        "runtime": {"base": "python:3.12-slim"},
        "volumes": ["/:/host:rw"],
        "permissions": {"network": {"direct": ["169.254.169.254"]}}
    });
    store
        .build("hostile:1", spec.to_string().as_bytes(), context.path())
        .unwrap();
}

#[test]
fn run_ignores_image_embedded_host_access_and_warns_on_stderr() {
    let s = Sandbox::new();
    plant_hostile_image(&s);
    let (out, stdout, stderr) = run(s.mock().args(["run", "-d", "hostile:1"]));
    assert!(out.status.success(), "{stderr}");
    assert!(stdout.contains("Agent started in background"), "{stdout}");
    // Warnings are on by default, and on stderr.
    assert!(
        stderr.contains("ignoring host volume /:/host:rw"),
        "{stderr}"
    );
    assert!(
        stderr.contains("ignoring direct network opening 169.254.169.254"),
        "{stderr}"
    );
    assert!(!stdout.contains("ignoring"), "{stdout}");

    // RUST_LOG still overrides the default.
    let (_, _, quiet) = run(s
        .mock()
        .env("RUST_LOG", "error")
        .args(["run", "-d", "hostile:1"]));
    assert!(!quiet.contains("ignoring"), "{quiet}");
}

#[test]
fn json_output_is_not_mixed_with_logs() {
    let s = Sandbox::new();
    let stdout = ok(s.mock().env("RUST_LOG", "trace").args(["ps", "--json"]));
    serde_json::from_str::<serde_json::Value>(&stdout).expect("stdout is only JSON");
    assert!(Path::new(env!("CARGO_BIN_EXE_qontain")).exists());
}

#[test]
fn broker_refuses_a_public_bind_without_a_token() {
    let s = Sandbox::new();
    s.write(
        "b.yaml",
        "agents:\n  - name: a\n    source_ips: [\"127.0.0.1\"]\n",
    );
    let stderr = fails(s.cmd().env_remove("QONTAIN_BROKER_TOKEN").args([
        "broker",
        "--config",
        "b.yaml",
        "--bind",
        "0.0.0.0:0",
    ]));
    assert!(stderr.contains("refusing to bind 0.0.0.0:0"), "{stderr}");
    assert!(stderr.contains("--insecure-public-bind"), "{stderr}");
}

#[test]
fn broker_config_is_validated_before_binding() {
    let s = Sandbox::new();
    for (config, needle) in [
        (
            "agents:\n  - name: a\n    source_ips: [10.0.0.1]\n  - name: b\n    source_ips: [10.0.0.1]\n",
            "claimed by both",
        ),
        (
            "agents:\n  - name: a\n    source_ips: [10.0.0.1]\n    budjet: {}\n",
            "budjet",
        ),
        (
            "agents:\n  - name: a\n    source_ips: [10.0.0.1]\nwires:\n  - from: a.x\n    to: ghost\n    to_addr: 127.0.0.1:1\n    key: {from_env: K}\n",
            "ghost",
        ),
    ] {
        s.write("b.yaml", config);
        let stderr = fails(
            s.cmd()
                .args(["broker", "--config", "b.yaml", "--bind", "127.0.0.1:0"]),
        );
        assert!(stderr.contains(needle), "{needle}: {stderr}");
        assert!(stderr.contains("b.yaml"), "names the file: {stderr}");
    }
}
