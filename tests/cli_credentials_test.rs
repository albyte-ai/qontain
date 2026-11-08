//! Broker-held credentials through the CLI: a missing secret fails the
//! start with a clear error, passing the credential's variable to the agent
//! too is warned about, and the secret is never written to output, state,
//! the usage file, the flight recorder or a built image.

use std::path::Path;
use std::process::{Command, Output};

const SECRET: &str = "sk-ant-cli-secret-4be7a2";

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
            .env("QONTAIN_MOCK_RUNTIME", "1")
            .env_remove("QONTAIN_FORCE_SUPERVISOR")
            .env("RUST_LOG", "trace")
            .current_dir(self.dir.path());
        cmd
    }

    fn write(&self, name: &str, content: &str) {
        std::fs::write(self.dir.path().join(name), content).unwrap();
    }
}

fn output(cmd: &mut Command) -> (Output, String) {
    let out = cmd.output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out, text)
}

/// Every file under `dir`, as (path, contents).
fn files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(files(&path));
        } else if let Ok(bytes) = std::fs::read(&path) {
            found.push((path.display().to_string(), bytes));
        }
    }
    found
}

fn assert_no_secret(dir: &Path) {
    let all = files(dir);
    for (path, bytes) in &all {
        assert!(
            !String::from_utf8_lossy(bytes).contains(SECRET),
            "{path} contains the secret"
        );
    }
}

const AGENT: &str = "name: cred-agent\nversion: \"1.0\"\nruntime:\n  base: python:3.12\nmodel: m\nentrypoint: agent.py\npermissions:\n  network:\n    outbound: [api.anthropic.com]\n    credentials:\n      api.anthropic.com: {header: x-api-key, from_env: QONTAIN_CLI_TEST_KEY}\n";

#[test]
fn run_fails_up_front_when_the_secret_is_not_set() {
    let s = Sandbox::new();
    s.write("agent.yaml", AGENT);
    let (out, text) = output(s.cmd().env_remove("QONTAIN_CLI_TEST_KEY").args([
        "run",
        "--file",
        "agent.yaml",
        "-d",
    ]));
    assert!(!out.status.success(), "{text}");
    assert!(text.contains("credential for api.anthropic.com"), "{text}");
    assert!(
        text.contains("QONTAIN_CLI_TEST_KEY is not set in qontain's environment"),
        "{text}"
    );
    assert!(!text.contains("Agent started"), "{text}");
}

#[test]
fn run_never_writes_the_secret_and_warns_when_the_agent_is_given_it() {
    let s = Sandbox::new();
    s.write("agent.yaml", AGENT);
    let (out, text) = output(s.cmd().env("QONTAIN_CLI_TEST_KEY", SECRET).args([
        "run",
        "--file",
        "agent.yaml",
        "-d",
        "--name",
        "cred-agent",
    ]));
    assert!(out.status.success(), "{text}");
    assert!(
        !text.contains(SECRET),
        "run output contains the secret: {text}"
    );
    assert!(!text.contains("warning:"), "{text}");

    let (out, text) = output(s.cmd().env("QONTAIN_CLI_TEST_KEY", SECRET).args([
        "run",
        "--file",
        "agent.yaml",
        "-d",
        "-e",
        "QONTAIN_CLI_TEST_KEY=copied",
    ]));
    assert!(out.status.success(), "{text}");
    assert!(
        text.contains("warning:") && text.contains("QONTAIN_CLI_TEST_KEY"),
        "{text}"
    );
    assert!(!text.contains(SECRET), "{text}");

    let (_, text) = output(s.cmd().env("QONTAIN_CLI_TEST_KEY", SECRET).args([
        "inspect",
        "--json",
        "mock-researcher",
    ]));
    assert!(!text.contains(SECRET), "{text}");
    assert_no_secret(s.home.path());
    assert_no_secret(s.dir.path());
}

#[test]
fn built_images_carry_no_credentials() {
    let s = Sandbox::new();
    s.write("Qontainfile.yaml", AGENT);
    let (out, text) = output(s.cmd().env("QONTAIN_CLI_TEST_KEY", SECRET).arg("build"));
    assert!(out.status.success(), "{text}");
    assert!(
        text.contains("credential for api.anthropic.com is not stored"),
        "{text}"
    );
    assert_no_secret(s.home.path());
    let images = s.home.path().join(".qontain").join("agent-images");
    let stored: Vec<_> = files(&images)
        .into_iter()
        .filter(|(_, bytes)| String::from_utf8_lossy(bytes).contains("cred-agent"))
        .collect();
    assert!(!stored.is_empty(), "no image config found");
    for (path, bytes) in stored {
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains("QONTAIN_CLI_TEST_KEY"), "{path}: {text}");
        assert!(!text.contains("credentials"), "{path}: {text}");
    }
}

#[test]
fn the_standalone_broker_fails_to_start_without_its_secret() {
    let s = Sandbox::new();
    s.write(
        "b.yaml",
        "agents:\n  - name: a\n    source_ips: [127.0.0.1]\n    outbound: [api.openai.com]\n    credentials:\n      api.openai.com: {header: authorization, scheme: Bearer, from_env: QONTAIN_CLI_TEST_BROKER_KEY}\n",
    );
    let (out, text) = output(s.cmd().env_remove("QONTAIN_CLI_TEST_BROKER_KEY").args([
        "broker",
        "--config",
        "b.yaml",
        "--bind",
        "127.0.0.1:0",
    ]));
    assert!(!out.status.success(), "{text}");
    assert!(text.contains("agent 'a'"), "{text}");
    assert!(
        text.contains("QONTAIN_CLI_TEST_BROKER_KEY is not set"),
        "{text}"
    );
}

#[test]
fn compose_fails_before_starting_anything_when_a_secret_is_missing() {
    let s = Sandbox::new();
    s.write(
        "qontain-compose.yaml",
        "agents:\n  a:\n    image: busybox:latest\n    outbound: [api.anthropic.com]\n    credentials:\n      api.anthropic.com: {header: x-api-key, from_env: QONTAIN_CLI_TEST_COMPOSE_KEY}\n",
    );
    let (out, text) = output(
        s.cmd()
            .env_remove("QONTAIN_MOCK_RUNTIME")
            .env_remove("QONTAIN_CLI_TEST_COMPOSE_KEY")
            .args(["compose", "up", "-f", "qontain-compose.yaml"]),
    );
    assert!(!out.status.success(), "{text}");
    assert!(
        text.contains("QONTAIN_CLI_TEST_COMPOSE_KEY is not set"),
        "{text}"
    );
    assert!(!text.contains("a started"), "{text}");
}
