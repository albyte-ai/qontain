//! Helpers shared by the integration tests: a private HOME and working
//! directory per test with the qontain binary run in them, and the state
//! files earlier qontain versions wrote.
#![allow(dead_code, reason = "each test binary uses a subset of these")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

/// A minimal valid Qontainfile.
pub const AGENT: &str = "name: test-agent\nversion: \"1.0\"\nruntime:\n  base: python:3.12\nmodel: test-model\nentrypoint: agent.py\n";

/// The default compose file name.
pub const COMPOSE_FILE: &str = "qontain-compose.yaml";

/// A compose file with one agent and nothing else.
pub const SOLO_COMPOSE: &str = "agents:\n  solo:\n    image: solo:latest\n";

/// How often [`wait_until`] checks its condition.
const POLL_INTERVAL: Duration = Duration::from_millis(100);
/// How long [`run`] lets a command take: one that should exit but serves
/// instead (a refused start that went ahead) fails the test rather than
/// hanging it.
const COMMAND_DEADLINE: Duration = Duration::from_secs(120);
/// How often [`run`] checks whether its command has exited.
const EXIT_POLL: Duration = Duration::from_millis(5);

/// A HOME and a working directory for one test, so no test touches the
/// real ~/.qontain or another test's state.
pub struct Sandbox {
    pub home: tempfile::TempDir,
    pub dir: tempfile::TempDir,
}

impl Default for Sandbox {
    fn default() -> Self {
        Self::new()
    }
}

impl Sandbox {
    pub fn new() -> Self {
        Self {
            home: tempfile::tempdir().unwrap(),
            dir: tempfile::tempdir().unwrap(),
        }
    }

    /// The qontain binary run in this sandbox, without the variables of the
    /// calling environment that change what it does.
    pub fn cmd(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_qontain"));
        cmd.env("HOME", self.home.path())
            .env("NO_COLOR", "1")
            .env_remove("QONTAIN_HOME")
            .env_remove("QONTAIN_MOCK_RUNTIME")
            .env_remove("QONTAIN_FORCE_SUPERVISOR")
            .env_remove("QONTAIN_BROKER_TOKEN")
            .env_remove("RUST_LOG")
            .current_dir(self.dir.path());
        cmd
    }

    /// [`Sandbox::cmd`] with the mock runtime: no sandbox is started.
    pub fn mock(&self) -> Command {
        let mut cmd = self.cmd();
        cmd.env("QONTAIN_MOCK_RUNTIME", "1");
        cmd
    }

    /// [`Sandbox::mock`] that still spawns the detached compose supervisor.
    pub fn supervised(&self) -> Command {
        let mut cmd = self.mock();
        cmd.env("QONTAIN_FORCE_SUPERVISOR", "1");
        cmd
    }

    /// Write `content` to `name` in the working directory.
    pub fn write(&self, name: &str, content: &str) -> PathBuf {
        let path = self.dir.path().join(name);
        std::fs::write(&path, content).unwrap();
        path
    }

    /// `~/.qontain`, created.
    pub fn qontain_dir(&self) -> PathBuf {
        let dir = self.home.path().join(".qontain");
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Write `~/.qontain/<name>`, creating its directory.
    pub fn write_state(&self, name: &str, content: &str) -> PathBuf {
        let path = self.qontain_dir().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, content).unwrap();
        path
    }

    /// Record one running agent in `~/.qontain/state.json`.
    pub fn register_agent(&self, name: &str, pid: u32, started_at: &str) -> PathBuf {
        self.register_agents(&[(name, pid)], started_at)
    }

    /// Record running agents, by name and pid, in `~/.qontain/state.json`.
    pub fn register_agents(&self, agents: &[(&str, u32)], started_at: &str) -> PathBuf {
        let agents: serde_json::Map<String, serde_json::Value> = agents
            .iter()
            .map(|&(name, pid)| {
                let id = format!("id-{name}");
                let agent = serde_json::json!({
                    "id": id, "name": name, "image": "i", "pid": pid,
                    "ports": [], "started_at": started_at, "isolation": "native",
                    "cgroup_path": null, "container_ip": null,
                });
                (id, agent)
            })
            .collect();
        let state = serde_json::json!({ "agents": agents });
        self.write_state("state.json", &state.to_string())
    }

    /// Write the flight recorder log of run `run_id`.
    pub fn write_events(&self, run_id: &str, lines: &[&str]) -> PathBuf {
        self.write_state(&format!("events/{run_id}.jsonl"), &lines.join("\n"))
    }

    /// Record a supervisor with `pid` in `~/.qontain/supervisors`.
    pub fn register_supervisor(&self, pid: u32) -> PathBuf {
        self.write_state(
            "supervisors/0123456789abcdef.json",
            &format!(
                r#"{{"pid":{pid},"broker_port":null,"compose_file":"/x/compose.yaml","started_at":0}}"#
            ),
        )
    }

    /// Number of files in `~/.qontain/<dir>`, 0 when it does not exist.
    pub fn count_files(&self, dir: &str) -> usize {
        std::fs::read_dir(self.home.path().join(".qontain").join(dir)).map_or(0, |d| d.count())
    }
}

/// Run `cmd` and return its status, stdout and stderr.
pub fn run(cmd: &mut Command) -> (Output, String, String) {
    let mut child = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let drain = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            if let Some(mut pipe) = pipe {
                pipe.read_to_end(&mut bytes).unwrap();
            }
            bytes
        })
    };
    let stdout = drain(child.stdout.take().map(|p| Box::new(p) as _));
    let stderr = drain(child.stderr.take().map(|p| Box::new(p) as _));
    let deadline = Instant::now() + COMMAND_DEADLINE;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("{cmd:?} ran over {COMMAND_DEADLINE:?}");
        }
        std::thread::sleep(EXIT_POLL);
    };
    let out = Output {
        status,
        stdout: stdout.join().unwrap(),
        stderr: stderr.join().unwrap(),
    };
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    (out, stdout, stderr)
}

/// Run `cmd`, assert it succeeded, and return its stdout.
pub fn ok(cmd: &mut Command) -> String {
    let (out, stdout, stderr) = run(cmd);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    stdout
}

/// Run `cmd`, assert it failed with exit status 1, and return its stderr.
pub fn fails(cmd: &mut Command) -> String {
    let (out, stdout, stderr) = run(cmd);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    stderr
}

/// Run `cmd`, assert clap refused its arguments (exit status 2), and return
/// its stderr.
pub fn usage_error(cmd: &mut Command) -> String {
    let (out, stdout, stderr) = run(cmd);
    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    stderr
}

/// Poll `done` until it holds, failing the test after `timeout`.
pub fn wait_until(what: &str, timeout: Duration, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// `tests/fixtures/state/<path>`. `current` holds the formats written
/// today and `v0` the older shapes still accepted; when a format changes,
/// add the old shape as a new fixture rather than editing these.
pub fn state_fixture(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/state")
        .join(path)
}

/// A copy of a state fixture in a fresh directory: loading a corrupt file
/// moves it aside, which must not touch the fixture.
pub fn copy_state_fixture(path: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join(Path::new(path).file_name().unwrap());
    std::fs::copy(state_fixture(path), &copy).unwrap();
    (dir, copy)
}

/// A state fixture parsed as JSON.
pub fn state_fixture_json(path: &str) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(state_fixture(path)).unwrap()).unwrap()
}
