//! Stdio servers in qontain's native sandbox: the namespaces, seccomp
//! policy, cgroup and firewall an agent gets, with the server's stdin,
//! stdout and stderr as pipes to qontain, and the broker as the only
//! destination its network reaches.

use super::{LaunchedServer, Launcher, ServerPlan, ServerProcess, server_env};
use crate::runtime::BrokerHandle;
use crate::runtime::backend::DEFAULT_WORKDIR;
use crate::runtime::sandbox_registry::{Entry, Sandbox, SandboxRegistry, release};
use anyhow::{Context, Result};
use async_trait::async_trait;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;
use std::time::Duration;

/// Memory a server's cgroup allows.
const SERVER_MEMORY_BYTES: u64 = 512 * 1024 * 1024;
/// One CPU, in thousandths.
const SERVER_CPU_MILLICORES: u32 = 1000;
/// The most tasks a server's cgroup allows, as an agent's.
const SERVER_PIDS_MAX: u64 = 256;

/// Starts stdio servers in the native sandbox. Needs root, as agents do.
pub struct NativeLauncher;

#[async_trait]
impl Launcher for NativeLauncher {
    async fn launch(&self, plan: &ServerPlan, broker: &BrokerHandle) -> Result<LaunchedServer> {
        anyhow::ensure!(
            nix::unistd::geteuid().is_root(),
            "{}: the native sandbox needs root (cgroups, network namespaces and iptables): run \
             qontain with sudo",
            plan.principal
        );
        let paths = crate::runtime::RuntimePaths::from_home()?;
        let image_store = qontain_oci::ImageStore::new(&paths.images())?;
        let pulled = crate::runtime::image::pull_base(&image_store, &plan.image)
            .await
            .with_context(|| format!("{}: image {}", plan.principal, plan.image))?;
        let broker_url = format!("http://{}", qontain_native::BROKER_VIRTUAL_IP);
        let env = crate::runtime::agent_env::with_image_env(
            pulled.env,
            server_env(plan, &broker_url, broker.token.as_deref()),
        );
        let config = sandbox_config(
            plan,
            pulled.rootfs.to_string_lossy().into_owned(),
            env,
            broker.port,
        );
        let pipes = Pipes::new()?;
        let options = qontain_native::SandboxOptions {
            stdio: Some(pipes.sandbox_ends()),
            ..Default::default()
        };
        let principal = plan.principal.clone();
        // The sandbox's parent-death signal follows the thread that forks
        // it, so it is forked on the spawner thread, which lives as long
        // as qontain does.
        let (container, pipes) = crate::runtime::spawner::on_spawner(move || {
            let started = qontain_native::NativeContainer::start_with(&config, &options);
            (started, pipes)
        })
        .await?;
        let container = container.with_context(|| format!("cannot start {principal}"))?;
        let source_ip = container.container_ip().to_string();
        let pid = container.pid;
        let entry = SandboxRegistry::default().insert(
            &pid.to_string(),
            &principal,
            Sandbox::new(container),
        );
        let (stdin, stdout, stderr) = pipes.into_qontain_ends()?;
        Ok(LaunchedServer {
            stdin: Box::new(stdin),
            stdout: Box::new(stdout),
            stderr: Box::new(stderr),
            source_ip,
            process: Arc::new(NativeProcess { entry }),
        })
    }
}

/// The sandbox a server runs in: no ports, volumes or direct destinations,
/// and its network reaching the broker on `broker_port` only.
fn sandbox_config(
    plan: &ServerPlan,
    root_path: String,
    env: Vec<String>,
    broker_port: u16,
) -> qontain_native::NativeContainerConfig {
    qontain_native::NativeContainerConfig {
        name: plan.principal.clone(),
        root_path,
        entrypoint: plan.command.clone(),
        args: plan.args.clone(),
        env,
        workdir: DEFAULT_WORKDIR.to_string(),
        memory_bytes: SERVER_MEMORY_BYTES,
        cpu_millicores: SERVER_CPU_MILLICORES,
        pids_max: SERVER_PIDS_MAX,
        ports: vec![],
        volumes: vec![],
        allowed_outbound: vec![],
        broker_port: Some(broker_port),
        vmm: None,
    }
}

/// The three pipes between qontain and a server: the sandbox's ends,
/// closed here once it has started so the server's exit reads as EOF, and
/// qontain's.
struct Pipes {
    stdin: (OwnedFd, OwnedFd),
    stdout: (OwnedFd, OwnedFd),
    stderr: (OwnedFd, OwnedFd),
}

impl Pipes {
    /// Every end is close-on-exec, so no other process qontain starts
    /// inherits one.
    fn new() -> Result<Self> {
        let pipe = || -> Result<(OwnedFd, OwnedFd)> {
            let (read, write) =
                std::io::pipe().context("cannot create a pipe for an MCP server")?;
            Ok((read.into(), write.into()))
        };
        Ok(Self {
            stdin: pipe()?,
            stdout: pipe()?,
            stderr: pipe()?,
        })
    }

    fn sandbox_ends(&self) -> qontain_native::SandboxStdio {
        qontain_native::SandboxStdio {
            stdin: self.stdin.0.as_raw_fd(),
            stdout: self.stdout.1.as_raw_fd(),
            stderr: self.stderr.1.as_raw_fd(),
        }
    }

    /// qontain's ends, as async pipes; the sandbox's are closed.
    fn into_qontain_ends(
        self,
    ) -> Result<(
        tokio::net::unix::pipe::Sender,
        tokio::net::unix::pipe::Receiver,
        tokio::net::unix::pipe::Receiver,
    )> {
        let Self {
            stdin: (_, stdin),
            stdout: (stdout, _),
            stderr: (stderr, _),
        } = self;
        Ok((
            tokio::net::unix::pipe::Sender::from_owned_fd(stdin)?,
            tokio::net::unix::pipe::Receiver::from_owned_fd(stdout)?,
            tokio::net::unix::pipe::Receiver::from_owned_fd(stderr)?,
        ))
    }
}

/// A server's sandbox, reaped the moment it exits.
struct NativeProcess {
    entry: Arc<Entry>,
}

#[async_trait]
impl ServerProcess for NativeProcess {
    async fn exited(&self) -> Option<i32> {
        self.entry.exited().await
    }

    async fn stop(&self, grace: Duration) {
        self.entry.signal(nix::sys::signal::Signal::SIGTERM);
        self.entry.wait_exit(grace).await;
        if let Some(sandbox) = self.entry.take_sandbox() {
            release(sandbox).await;
        }
    }
}

impl Drop for NativeProcess {
    /// A server not stopped first (its session was dropped) is killed: its
    /// sandbox's teardown runs off the async workers when there are any.
    fn drop(&mut self) {
        let Some(sandbox) = self.entry.take_sandbox() else {
            return;
        };
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => drop(handle.spawn_blocking(move || drop(sandbox))),
            Err(_) => drop(sandbox),
        }
    }
}

#[cfg(test)]
mod tests;
