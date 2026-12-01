//! `qontain broker`: the egress broker run standalone from a config file.

mod common;

use common::{Sandbox, fails};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::Stdio;
use std::time::Duration;

const READ_TIMEOUT: Duration = Duration::from_secs(2);

const ONE_AGENT: &str = "agents:\n  - name: a\n    source_ips: [\"127.0.0.1\"]\n";

/// A blocking `GET path` on `addr`, returning the status code and body.
fn get(addr: &str, path: &str) -> (u16, String) {
    get_with(addr, path, "")
}

/// [`get`] with `headers` (each ending in CRLF) added to the request.
fn get_with(addr: &str, path: &str, headers: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(READ_TIMEOUT)).unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\n{headers}Connection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let status = response
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("no status line: {response}"));
    let body = response.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

#[test]
fn a_missing_config_is_named_in_the_error() {
    let s = Sandbox::new();
    let stderr = fails(s.cmd().args(["broker", "--config", "/nonexistent/x.yaml"]));
    assert!(
        stderr.contains("cannot read broker config /nonexistent/x.yaml"),
        "{stderr}"
    );
}

#[test]
fn the_broker_serves_health_and_metrics_until_sigterm() {
    let s = Sandbox::new();
    s.write(
        "b.yaml",
        r#"
agents:
  - name: a
    source_ips: ["127.0.0.1"]
    outbound: ["api.anthropic.com"]
  - name: b
    source_ips: ["127.0.0.2"]
wires:
  - from: a.findings
    to: b
    to_addr: "127.0.0.1:18099"
    key: {from_env: QONTAIN_TEST_WIRE_KEY}
"#,
    );
    let mut command = s.cmd();
    command.env("QONTAIN_TEST_WIRE_KEY", "k".repeat(32));
    let mut broker = RunningBroker::start(command);

    assert_eq!(get(&broker.addr, "/healthz").0, 200);
    let (status, body) = get(&broker.addr, "/metrics");
    assert_eq!(status, 200);
    assert!(body.contains("qontain_egress_requests_total"), "{body}");

    // SAFETY: the pid is the broker child this test spawned and still owns.
    unsafe { libc::kill(broker.child.id() as i32, libc::SIGTERM) };
    let status = broker.child.wait().unwrap();
    assert!(status.success(), "{status}");
    let mut rest = String::new();
    broker.stdout.read_to_string(&mut rest).unwrap();
    assert!(
        rest.contains("SIGTERM received; broker shutting down"),
        "{rest}"
    );
}

/// A broker child, killed when dropped so a failed assertion never leaves
/// it running.
struct RunningBroker {
    child: std::process::Child,
    stdout: BufReader<std::process::ChildStdout>,
    addr: String,
}

impl Drop for RunningBroker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl RunningBroker {
    /// `qontain broker` on `b.yaml` and a free loopback port, run with
    /// `command`'s environment, once it says where it listens.
    fn start(mut command: std::process::Command) -> Self {
        let mut child = command
            .args(["broker", "--config", "b.yaml", "--bind", "127.0.0.1:0"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut broker = Self {
            child,
            stdout,
            addr: String::new(),
        };
        let first = broker.line_starting("qontain broker listening on ");
        broker.addr = first["qontain broker listening on ".len()..].to_string();
        broker
    }

    /// A broker for one agent with `token` as its broker token and
    /// `/metrics` behind it.
    fn with_token(s: &Sandbox, token: &str) -> Self {
        s.write("b.yaml", ONE_AGENT);
        let mut command = s.cmd();
        command
            .env("QONTAIN_BROKER_TOKEN", token)
            .env("QONTAIN_METRICS_AUTH", "1");
        Self::start(command)
    }

    /// The next banner line that starts with `prefix`.
    fn line_starting(&mut self, prefix: &str) -> String {
        let mut line = String::new();
        while !line.trim_start().starts_with(prefix) {
            line.clear();
            assert_ne!(
                self.stdout.read_line(&mut line).unwrap(),
                0,
                "no {prefix} line"
            );
        }
        line.trim().to_string()
    }
}

#[test]
fn the_broker_token_from_the_environment_guards_its_endpoints() {
    let s = Sandbox::new();
    let mut broker = RunningBroker::with_token(&s, "s3cret-token");
    assert_eq!(broker.line_starting("auth:"), "auth: on (bearer token)");
    let addr = &broker.addr;
    assert_eq!(get(addr, "/metrics").0, 401);
    assert_eq!(
        get_with(addr, "/metrics", "x-qontain-token: other\r\n").0,
        401
    );
    assert_eq!(
        get_with(addr, "/metrics", "x-qontain-token: s3cret-token\r\n").0,
        200
    );
}

#[test]
fn an_empty_broker_token_leaves_the_broker_without_authentication() {
    let s = Sandbox::new();
    let mut broker = RunningBroker::with_token(&s, "");
    assert_eq!(broker.line_starting("auth:"), "auth: OFF");
    assert_eq!(get(&broker.addr, "/metrics").0, 200);
}

#[test]
fn a_public_bind_without_a_token_is_refused() {
    let s = Sandbox::new();
    s.write("b.yaml", ONE_AGENT);
    let stderr = fails(
        s.cmd()
            .args(["broker", "--config", "b.yaml", "--bind", "0.0.0.0:0"]),
    );
    assert!(stderr.contains("refusing to bind 0.0.0.0:0"), "{stderr}");
    assert!(stderr.contains("--insecure-public-bind"), "{stderr}");
}

#[test]
fn the_config_is_validated_before_binding() {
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

#[test]
fn a_missing_credential_secret_fails_the_start() {
    let s = Sandbox::new();
    s.write(
        "b.yaml",
        "agents:\n  - name: a\n    source_ips: [127.0.0.1]\n    outbound: [api.openai.com]\n    credentials:\n      api.openai.com: {header: authorization, scheme: Bearer, from_env: QONTAIN_CLI_TEST_BROKER_KEY}\n",
    );
    let stderr = fails(s.cmd().env_remove("QONTAIN_CLI_TEST_BROKER_KEY").args([
        "broker",
        "--config",
        "b.yaml",
        "--bind",
        "127.0.0.1:0",
    ]));
    assert!(stderr.contains("agent 'a'"), "{stderr}");
    assert!(
        stderr.contains("QONTAIN_CLI_TEST_BROKER_KEY is not set"),
        "{stderr}"
    );
}
