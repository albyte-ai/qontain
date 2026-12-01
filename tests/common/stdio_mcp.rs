//! A fake stdio MCP server (tests/fixtures/mcp/stdio_server.py, run with
//! python3) and a launcher that starts it as a plain child process, for the
//! tests of what qontain does around a server's sandbox: the sandbox itself
//! needs root and is covered by scripts/mcp-stdio-e2e.sh.
//!
//! Declared from a test file as `mod common { pub mod stdio_mcp; }`.
#![allow(dead_code)]

use anyhow::Result;
use async_trait::async_trait;
use qontain::runtime::BrokerHandle;
use qontain::runtime::mcp_servers::{
    LaunchedServer, Launcher, ServerPlan, ServerProcess, server_env,
};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;

/// The fake server's script.
pub const SCRIPT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/mcp/stdio_server.py"
);
/// What the fake server's command is in a spec: env, which finds python3
/// on the PATH the launcher passes on.
pub const COMMAND: &str = "/usr/bin/env";
/// The status the fake server's `crash` tool exits with.
pub const CRASH_STATUS: i32 = 3;

/// The arguments that run the fake server under [`COMMAND`].
pub fn args() -> Vec<String> {
    vec!["python3".into(), "-I".into(), SCRIPT.into()]
}

/// The messages the fake server logged to `log`, in order.
pub fn received(log: &Path) -> Vec<Value> {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).expect("the fake server logs JSON"))
        .collect()
}

/// A started fake server, outside any sandbox, its exit published on a
/// channel.
pub struct PlainProcess {
    pid: u32,
    exit: watch::Receiver<Option<i32>>,
}

impl PlainProcess {
    /// Start `command` with `args` and exactly `env`, its stdio piped.
    pub fn spawn(
        command: &str,
        args: &[String],
        env: Vec<(String, String)>,
    ) -> (
        Arc<Self>,
        tokio::process::ChildStdin,
        tokio::process::ChildStdout,
        tokio::process::ChildStderr,
    ) {
        let mut child = tokio::process::Command::new(command)
            .args(args)
            .env_clear()
            .envs(env)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("start the fake MCP server");
        let pid = child.id().expect("a started child has a pid");
        let stdin = child.stdin.take().expect("piped stdin");
        let stdout = child.stdout.take().expect("piped stdout");
        let stderr = child.stderr.take().expect("piped stderr");
        let (tx, exit) = watch::channel(None);
        tokio::spawn(async move {
            let status = child.wait().await.ok().and_then(|s| s.code());
            tx.send_replace(Some(status.unwrap_or(-1)));
        });
        (Arc::new(Self { pid, exit }), stdin, stdout, stderr)
    }

    pub fn has_exited(&self) -> bool {
        self.exited_status().is_some()
    }

    /// The exit status, once it has exited.
    pub fn exited_status(&self) -> Option<i32> {
        *self.exit.borrow()
    }

    fn signal(&self, signal: i32) {
        if !self.has_exited() {
            // SAFETY: kill takes integers; the child is unreaped until its
            // exit is published, so the pid is still its.
            unsafe { libc::kill(self.pid as i32, signal) };
        }
    }
}

#[async_trait]
impl ServerProcess for PlainProcess {
    async fn exited(&self) -> Option<i32> {
        let mut exit = self.exit.clone();
        *exit.wait_for(Option::is_some).await.ok()?
    }

    async fn stop(&self, grace: Duration) {
        self.signal(libc::SIGTERM);
        let mut exit = self.exit.clone();
        if tokio::time::timeout(grace, exit.wait_for(Option::is_some))
            .await
            .is_err()
        {
            self.signal(libc::SIGKILL);
            let _ = exit.wait_for(Option::is_some).await;
        }
    }
}

/// A launched server: what it was started from, the variables it got, and
/// its process.
type Launched = (ServerPlan, Vec<String>, Arc<PlainProcess>);

/// Starts each plan's command as a plain child process with the variables
/// qontain gives a server, its received messages logged under `dir`.
pub struct PlainLauncher {
    dir: PathBuf,
    pub launched: Mutex<Vec<Launched>>,
}

impl PlainLauncher {
    pub fn new(dir: &Path) -> Arc<Self> {
        Arc::new(Self {
            dir: dir.to_path_buf(),
            launched: Mutex::new(Vec::new()),
        })
    }

    /// Where the server of `principal` logs what it receives.
    pub fn log_of(&self, principal: &str) -> PathBuf {
        self.dir.join(format!("{principal}.jsonl"))
    }

    /// The variables the server of `principal` was started with.
    pub fn env_of(&self, principal: &str) -> Vec<String> {
        self.find(principal).1
    }

    pub fn process_of(&self, principal: &str) -> Arc<PlainProcess> {
        self.find(principal).2
    }

    fn find(&self, principal: &str) -> Launched {
        self.launched
            .lock()
            .unwrap()
            .iter()
            .find(|(plan, _, _)| plan.principal == principal)
            .cloned()
            .unwrap_or_else(|| panic!("{principal} was never launched"))
    }
}

#[async_trait]
impl Launcher for PlainLauncher {
    async fn launch(&self, plan: &ServerPlan, broker: &BrokerHandle) -> Result<LaunchedServer> {
        let url = format!("http://127.0.0.1:{}", broker.port);
        let env = server_env(plan, &url, broker.token.as_deref());
        let mut vars: Vec<(String, String)> = env
            .iter()
            .filter_map(|e| e.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        vars.push(("PATH".into(), std::env::var("PATH").unwrap_or_default()));
        vars.push((
            "FAKE_MCP_LOG".into(),
            self.log_of(&plan.principal).display().to_string(),
        ));
        let (process, stdin, stdout, stderr) = PlainProcess::spawn(&plan.command, &plan.args, vars);
        let index = self.launched.lock().unwrap().len();
        self.launched
            .lock()
            .unwrap()
            .push((plan.clone(), env, process.clone()));
        Ok(LaunchedServer {
            stdin: Box::new(stdin),
            stdout: Box::new(stdout),
            stderr: Box::new(stderr),
            source_ip: format!("127.0.0.{}", 100 + index),
            process,
        })
    }
}
