//! `qontain run`: one agent from a local image or a Qontainfile, in the
//! foreground or detached.

mod common;

use common::{AGENT, Sandbox, fails, ok, run, usage_error};
use rstest::rstest;

const SECRET: &str = "sk-ant-cli-secret-4be7a2";
/// A pid no process has: above the kernel's pid limit.
const DEAD_PID: u32 = 99_999_999;

const CREDENTIAL_AGENT: &str = "name: cred-agent\nversion: \"1.0\"\nruntime:\n  base: python:3.12\nmodel: m\nentrypoint: agent.py\npermissions:\n  network:\n    outbound: [api.anthropic.com]\n    credentials:\n      api.anthropic.com: {header: x-api-key, from_env: QONTAIN_CLI_TEST_KEY}\n";

/// Every file under `dir` whose contents include `needle`.
fn files_containing(dir: &std::path::Path, needle: &str) -> Vec<String> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(files_containing(&path, needle));
        } else if String::from_utf8_lossy(&std::fs::read(&path).unwrap()).contains(needle) {
            found.push(path.display().to_string());
        }
    }
    found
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
fn an_unknown_image_error_says_how_to_get_it() {
    let s = Sandbox::new();
    let stderr = fails(s.cmd().args(["run", "nonexistent-image:v1"]));
    assert!(
        stderr.contains("no local image nonexistent-image:v1"),
        "{stderr}"
    );
    assert!(stderr.contains("qontain pull"), "{stderr}");
}

#[test]
fn run_takes_an_image_or_a_file() {
    let s = Sandbox::new();
    s.write("agent.yaml", AGENT);
    let stdout = ok(s.mock().args(["run", "--file", "agent.yaml", "--detach"]));
    assert!(stdout.contains("Agent started in background"), "{stdout}");
    let stdout = ok(s
        .mock()
        .args(["run", "--file", "agent.yaml", "--detach", "test-agent:v1"]));
    assert!(stdout.contains("Agent started in background"), "{stdout}");
    let stderr = usage_error(s.mock().arg("run"));
    assert!(stderr.contains("<IMAGE>"), "{stderr}");
}

#[test]
fn a_foreground_run_reports_the_agent_running() {
    let s = Sandbox::new();
    s.write("agent.yaml", AGENT);
    let stdout = ok(s.mock().args(["run", "--file", "agent.yaml"]));
    assert!(stdout.contains("Agent running:"), "{stdout}");
}

#[test]
fn the_name_flag_names_the_agent() {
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
    assert!(stdout.contains("Starting agent: custom-name"), "{stdout}");
}

#[test]
fn the_spec_ports_apply_unless_p_replaces_them() {
    let s = Sandbox::new();
    s.write(
        "agent.yaml",
        &format!("{AGENT}ports:\n  - host: 18080\n    container: 8080\n"),
    );
    let stdout = ok(s.mock().args(["run", "--file", "agent.yaml", "-d"]));
    assert!(stdout.contains("Ports: 18080:8080\n"), "{stdout}");
    let stdout = ok(s
        .mock()
        .args(["run", "--file", "agent.yaml", "-d", "-p", "19090:90"]));
    assert!(stdout.contains("Ports: 19090:90\n"), "{stdout}");
}

#[test]
fn bad_names_ports_budgets_env_and_network_are_refused() {
    let s = Sandbox::new();
    s.write("agent.yaml", AGENT);
    let run = |extra: &[&str]| {
        let mut cmd = s.mock();
        cmd.args(["run", "--file", "agent.yaml", "-d"]).args(extra);
        fails(&mut cmd)
    };
    for name in ["../../tmp/x", "-rm", "Bad", "a/b"] {
        let stderr = run(&[&format!("--name={name}")]);
        assert!(stderr.contains("invalid agent name"), "{name}: {stderr}");
    }
    for port in ["0:80", "80:0", "8080", "x:80"] {
        let stderr = run(&["-p", port]);
        assert!(stderr.contains("port"), "{port}: {stderr}");
    }
    let stderr = run(&["-p", "080:80", "-p", "80:81"]);
    assert!(stderr.contains("duplicate host port: 80"), "{stderr}");
    for cost in ["NaN", "inf", "0", "-1"] {
        let stderr = run(&[&format!("--budget-cost={cost}")]);
        assert!(stderr.contains("max_cost_usd"), "{cost}: {stderr}");
    }
    let stderr = run(&["--budget-tokens", "0"]);
    assert!(stderr.contains("max_tokens"), "{stderr}");
    for env in ["NOEQUALS", "=value"] {
        let stderr = run(&["--env", env]);
        assert!(stderr.contains("KEY=VALUE"), "{env}: {stderr}");
    }
    let stderr = run(&["--network", "net"]);
    assert!(stderr.contains("--network is not supported"), "{stderr}");
}

#[test]
fn volumes_must_exist_have_an_absolute_target_and_a_known_mode() {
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
fn host_access_embedded_in_an_image_is_ignored_with_a_warning() {
    let s = Sandbox::new();
    plant_hostile_image(&s);
    let (out, stdout, stderr) = run(s.mock().args(["run", "-d", "hostile:1"]));
    assert!(out.status.success(), "{stderr}");
    assert!(stdout.contains("Agent started in background"), "{stdout}");
    assert!(
        stderr.contains("ignoring host volume /:/host:rw"),
        "{stderr}"
    );
    assert!(
        stderr.contains("ignoring direct network opening 169.254.169.254"),
        "{stderr}"
    );
    assert!(
        !stdout.contains("ignoring"),
        "warnings go to stderr: {stdout}"
    );

    let (_, _, quiet) = run(s
        .mock()
        .env("RUST_LOG", "error")
        .args(["run", "-d", "hostile:1"]));
    assert!(!quiet.contains("ignoring"), "RUST_LOG overrides: {quiet}");
}

#[test]
fn an_images_own_hosts_and_tools_are_granted_only_when_accepted() {
    let s = Sandbox::new();
    s.write(
        "Qontainfile.yaml",
        "name: asking\nversion: \"1.0\"\nruntime:\n  base: python:3.12-slim\nmodel: none\n\
         tools: [search]\npermissions:\n  network:\n    outbound: [api.anthropic.com]\n\
         budget:\n  max_cost_usd: 2.5\nentrypoint: agent.py\n",
    );
    s.write("agent.py", "#!/usr/bin/env python3\n");
    ok(s.mock().arg("build"));

    let stderr = fails(s.mock().args(["run", "--name", "asker", "asking:1.0"]));
    for needle in [
        "outbound hosts [api.anthropic.com]",
        "tools [search]",
        "max_cost_usd=2.5",
        "--accept-image-policy",
    ] {
        assert!(stderr.contains(needle), "{needle}: {stderr}");
    }

    let (out, stdout, stderr) = run(s.mock().args([
        "run",
        "--name",
        "asker",
        "--accept-image-policy",
        "asking:1.0",
    ]));
    assert!(out.status.success(), "{stderr}");
    assert!(
        stdout.contains("Image policy (accepted): outbound hosts [api.anthropic.com]"),
        "{stdout}"
    );

    ok(s.mock()
        .args(["run", "--name", "own", "--file", "Qontainfile.yaml"]));
}

#[test]
fn a_missing_credential_secret_fails_the_run_before_it_starts() {
    let s = Sandbox::new();
    s.write("agent.yaml", CREDENTIAL_AGENT);
    let (out, stdout, stderr) = run(s.mock().env_remove("QONTAIN_CLI_TEST_KEY").args([
        "run",
        "--file",
        "agent.yaml",
        "-d",
    ]));
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(
        stderr.contains("credential for api.anthropic.com"),
        "{stderr}"
    );
    assert!(
        stderr.contains("QONTAIN_CLI_TEST_KEY is not set in qontain's environment"),
        "{stderr}"
    );
    assert!(!stdout.contains("Agent started"), "{stdout}");
}

#[test]
fn the_credential_secret_is_never_written_and_passing_it_to_the_agent_is_warned_about() {
    let s = Sandbox::new();
    s.write("agent.yaml", CREDENTIAL_AGENT);
    let run_with = |extra: &[&str]| {
        let mut cmd = s.mock();
        cmd.env("QONTAIN_CLI_TEST_KEY", SECRET)
            .env("RUST_LOG", "trace")
            .args(["run", "--file", "agent.yaml", "-d"])
            .args(extra);
        let (out, stdout, stderr) = run(&mut cmd);
        assert!(out.status.success(), "{stderr}");
        format!("{stdout}{stderr}")
    };

    let text = run_with(&["--name", "cred-agent"]);
    assert!(!text.contains(SECRET), "{text}");
    assert!(!text.contains("warning:"), "{text}");

    let text = run_with(&["-e", "QONTAIN_CLI_TEST_KEY=copied"]);
    assert!(
        text.contains("warning:") && text.contains("QONTAIN_CLI_TEST_KEY"),
        "{text}"
    );
    assert!(!text.contains(SECRET), "{text}");

    let inspect = ok(s.mock().env("QONTAIN_CLI_TEST_KEY", SECRET).args([
        "inspect",
        "--json",
        "mock-researcher",
    ]));
    assert!(!inspect.contains(SECRET), "{inspect}");
    assert_eq!(
        files_containing(s.home.path(), SECRET),
        Vec::<String>::new()
    );
    assert_eq!(files_containing(s.dir.path(), SECRET), Vec::<String>::new());
}

#[test]
fn a_detached_run_under_the_name_of_a_running_agent_leaves_its_log_alone() {
    let s = Sandbox::new();
    s.write(
        "agent.yaml",
        &AGENT.replace(
            "  base: python:3.12\n",
            "  base: python:3.12\n  isolation: container\n",
        ),
    );
    s.register_agent("busy", std::process::id(), "0");
    let log = s.write_state("logs/run-busy.log", "the running agent's output\n");
    let stderr = fails(
        s.cmd()
            .args(["run", "-d", "--name", "busy", "--file", "agent.yaml"]),
    );
    assert!(
        stderr.contains("an agent named busy is already running"),
        "{stderr}"
    );
    assert_eq!(
        std::fs::read_to_string(log).unwrap(),
        "the running agent's output\n"
    );
}

/// The background process re-runs the agent and fails starting it; `run -d`
/// must report that failure from its log, not just exit, and must not take
/// the record of an earlier, dead agent of the same name for the new one.
#[rstest]
#[case::first_of_its_name(false)]
#[case::after_a_dead_agent_of_its_name(true)]
fn a_detached_agent_that_fails_during_startup_is_reported_with_its_cause(
    #[case] dead_predecessor: bool,
) {
    let s = Sandbox::new();
    if dead_predecessor {
        s.register_agent("bg-fail", DEAD_PID, "0");
    }
    let file = s.write(
        "Qontainfile.yaml",
        "name: bg-fail\nversion: \"1\"\nruntime:\n  base: registry.invalid/none:1\n  isolation: container\nmodel: none\nentrypoint: agent.sh\n",
    );
    let (out, stdout, stderr) = run(s
        .cmd()
        .args(["run", "-d", "--name", "bg-fail", "--file"])
        .arg(&file));
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.contains("Starting agent in background: bg-fail"),
        "{stdout}"
    );
    assert!(stderr.contains("agent exited during startup"), "{stderr}");

    // The cause depends on the host (without root the sandbox refuses; with
    // root the pull fails); whichever it is must be relayed.
    let log = std::fs::read_to_string(s.qontain_dir().join("logs/run-bg-fail.log")).unwrap();
    let cause = log
        .lines()
        .rev()
        .find(|l| l.starts_with("Error:"))
        .unwrap_or_else(|| panic!("no error in the log:\n{log}"));
    assert!(stderr.contains(cause), "{cause:?} not relayed: {stderr}");
    assert!(!log.contains('\x1b'), "log files get no colours:\n{log}");
}
