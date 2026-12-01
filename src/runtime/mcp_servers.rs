//! Stdio MCP servers qontain launches for a run. Each runs in a sandbox of
//! its own as the principal `<agent>.mcp.<server>`: its egress reaches the
//! broker from its own address, under its own allowlist, credentials and
//! budget, and its variables, secrets included, are never the agent's. It
//! starts before its agent, stops with the run, and is not restarted if
//! it exits: the exit is reported, and calls to it get a JSON-RPC error.
//!
//! The command and its arguments come only from the operator's own
//! configuration: an image's embedded spec carries no MCP servers at all
//! (`AgentSpec::strip_host_access`).

#[cfg(native_sandbox)]
mod native;

use crate::network::broker::{AgentPolicy, Credential, EgressBroker};
use crate::runtime::BrokerHandle;
use crate::runtime::agent_env::{self, BrokerEnv};
use crate::runtime::backend::{ALLOW_DOWNGRADE_ENV, downgrade_allowed};
use crate::spec::AgentSpec;
use crate::spec::agent::IsolationType;
use crate::spec::credentials::resolve_credentials;
use crate::spec::mcp::stdio::{principal, resolve_env};
use crate::spec::mcp::{McpEnvValue, McpMap, McpServerSpec};
use anyhow::{Context, Result};
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite};

#[cfg(native_sandbox)]
pub use native::NativeLauncher;

/// How long a server has to exit after its stdin closes, as the MCP stdio
/// transport asks a server to, before it is sent SIGTERM; and as long
/// again after that before it is killed.
pub const STOP_GRACE: Duration = Duration::from_secs(3);

/// What one stdio server is started with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerPlan {
    pub agent: String,
    pub server: String,
    /// `<agent>.mcp.<server>`: its sandbox's name and its broker principal.
    pub principal: String,
    /// The program's absolute path in the sandbox.
    pub command: String,
    pub args: Vec<String>,
    /// Its own variables as `NAME=value`, secrets read; see [`server_env`]
    /// for what it starts with.
    pub env: Vec<String>,
    /// The base image of its sandbox.
    pub image: String,
}

/// A started server: its pipes, the address its egress reaches the broker
/// from, and its process.
pub struct LaunchedServer {
    pub stdin: Box<dyn AsyncWrite + Send + Unpin>,
    pub stdout: Box<dyn AsyncRead + Send + Unpin>,
    pub stderr: Box<dyn AsyncRead + Send + Unpin>,
    pub source_ip: String,
    pub process: Arc<dyn ServerProcess>,
}

/// A running server's process.
#[async_trait]
pub trait ServerProcess: Send + Sync {
    /// Resolves once the process has exited, with its status when known.
    async fn exited(&self) -> Option<i32>;
    /// Ask it to stop (SIGTERM), kill it after `grace`, and release its
    /// sandbox.
    async fn stop(&self, grace: Duration);
}

/// Starts stdio servers. The native sandbox in a real run; tests drive one
/// of their own.
#[async_trait]
pub trait Launcher: Send + Sync {
    /// Start `plan`'s server, its egress pointed at `broker`.
    async fn launch(&self, plan: &ServerPlan, broker: &BrokerHandle) -> Result<LaunchedServer>;
}

/// The launcher this build starts servers with.
pub fn default_launcher() -> Arc<dyn Launcher> {
    #[cfg(native_sandbox)]
    return Arc::new(NativeLauncher);
    #[cfg(not(native_sandbox))]
    return Arc::new(Unsupported);
}

/// A build without the native sandbox launches nothing; `preflight`
/// refuses a spec that needs it first.
#[cfg(not(native_sandbox))]
struct Unsupported;

#[cfg(not(native_sandbox))]
#[async_trait]
impl Launcher for Unsupported {
    async fn launch(&self, plan: &ServerPlan, _: &BrokerHandle) -> Result<LaunchedServer> {
        anyhow::bail!("{}: {NEEDS_NATIVE}", plan.principal)
    }
}

/// Why a stdio server cannot run on this build or host.
const NEEDS_NATIVE: &str = "a stdio MCP server runs in qontain's native sandbox, which needs \
                            Linux; run the server behind Streamable HTTP and set url instead";

/// The stdio servers of `spec`, by name.
fn stdio_servers(spec: &AgentSpec) -> impl Iterator<Item = (&String, &McpServerSpec)> {
    spec.permissions.mcp.iter().filter(|(_, s)| s.is_stdio())
}

/// Refuse a spec whose stdio servers this host cannot run in a sandbox at
/// least as strict as its agent's: they need the native sandbox, and a
/// microVM agent's servers would be weaker than it unless the downgrade
/// is allowed.
pub fn preflight(spec: &AgentSpec) -> Result<()> {
    check_isolation(spec, cfg!(native_sandbox), downgrade_allowed())
}

fn check_isolation(spec: &AgentSpec, has_native: bool, allow_downgrade: bool) -> Result<()> {
    let Some((name, _)) = stdio_servers(spec).next() else {
        return Ok(());
    };
    if !has_native {
        anyhow::bail!("MCP server {name}: {NEEDS_NATIVE}");
    }
    if spec.runtime.isolation == IsolationType::MicroVM && !allow_downgrade {
        anyhow::bail!(
            "MCP server {name}: the agent runs in a microVM, and a stdio server runs in the \
             native sandbox, which isolates less. Set {ALLOW_DOWNGRADE_ENV}=1 to allow that, or \
             run the server behind Streamable HTTP and set url"
        );
    }
    Ok(())
}

/// What server `server` of agent `agent` (running `spec`) starts with, its
/// secrets read now. Errors name the server and the source, never the
/// secret.
pub fn plan(
    agent: &str,
    spec: &AgentSpec,
    server: &str,
    mcp: &McpServerSpec,
) -> Result<ServerPlan> {
    let env = resolve_env(mcp).with_context(|| format!("MCP server {server}"))?;
    Ok(ServerPlan {
        agent: agent.to_string(),
        server: server.to_string(),
        principal: principal(agent, server),
        command: mcp.command.clone(),
        args: mcp.args.clone(),
        env,
        image: mcp
            .image
            .clone()
            .unwrap_or_else(|| spec.runtime.base.clone()),
    })
}

/// The variables a server starts with: its own, then those that send its
/// egress through the broker at `broker_url`, which win.
pub fn server_env(plan: &ServerPlan, broker_url: &str, token: Option<&str>) -> Vec<String> {
    let own: HashMap<String, String> = plan
        .env
        .iter()
        .filter_map(|e| e.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    agent_env::agent_env(
        &[],
        &own,
        Some(BrokerEnv {
            url: broker_url,
            token,
        }),
    )
}

/// The broker policy of server `server`'s principal: its outbound,
/// credentials (read now) and budget, recorded as `record` says. It may
/// call no tools and reach no MCP server. Its address is set once it runs.
pub fn principal_policy(
    agent: &str,
    server: &str,
    mcp: &McpServerSpec,
    record: crate::spec::RecordMode,
) -> Result<AgentPolicy> {
    let principal = principal(agent, server);
    let credentials = resolve_credentials(&mcp.credentials)
        .with_context(|| format!("MCP server {principal}"))?
        .iter()
        .map(Credential::from_resolved)
        .collect::<Result<Vec<_>>>()?;
    let (allowed_hosts, outbound_rules) = crate::spec::outbound::split(&mcp.outbound);
    Ok(AgentPolicy {
        agent_name: principal,
        allowed_hosts,
        outbound_rules,
        budget: mcp.budget.clone(),
        credentials,
        record,
        ..Default::default()
    })
}

/// Read every secret of `agent`'s stdio servers now (their variables and
/// their egress credentials), so a missing one fails the run before
/// anything starts.
pub fn check_secrets(agent: &str, servers: &McpMap) -> Result<()> {
    for (server, mcp) in servers.iter().filter(|(_, s)| s.is_stdio()) {
        resolve_env(mcp).with_context(|| format!("MCP server {server} of agent {agent}"))?;
        principal_policy(agent, server, mcp, Default::default())?;
    }
    Ok(())
}

/// Names of `env_names` that are also where a stdio server's variable or
/// credential is read from: giving the agent that variable too would hand
/// it the server's secret.
pub fn secret_env_conflicts<'a>(
    servers: &McpMap,
    env_names: impl IntoIterator<Item = &'a str>,
) -> Vec<String> {
    let names: Vec<&str> = env_names.into_iter().collect();
    let mut conflicts: Vec<String> = servers
        .values()
        .filter(|s| s.is_stdio())
        .flat_map(|server| {
            let from_env = server.env.values().filter_map(|value| match value {
                McpEnvValue::Secret(source) => source.from_env.clone(),
                McpEnvValue::Value(_) => None,
            });
            let credentials = crate::spec::credentials::credential_env_conflicts(
                &server.credentials,
                names.iter().copied(),
            );
            from_env
                .filter(|var| names.contains(&var.as_str()))
                .chain(credentials)
                .collect::<Vec<_>>()
        })
        .collect();
    conflicts.sort();
    conflicts.dedup();
    conflicts
}

/// Copy a server's stderr to the run's logs (qontain's stderr), each line
/// prefixed with the server's principal, until it ends.
pub async fn forward_stderr(
    principal: String,
    stderr: impl AsyncRead + Unpin,
    mut log: impl std::io::Write,
) {
    let mut lines = tokio::io::BufReader::new(stderr).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let _ = writeln!(log, "[{principal}] {line}");
    }
}

/// One server a session started.
struct Running {
    agent: String,
    principal: String,
    connection: crate::network::broker::StdioConnection,
    process: Arc<dyn ServerProcess>,
    /// Set before a deliberate stop, so the exit is not reported as one.
    is_stopping: Arc<std::sync::atomic::AtomicBool>,
    _stderr: crate::runtime::AbortOnDrop,
    /// Reports the server's exit unless it is being stopped; awaited on a
    /// stop, so it has decided before the server is forgotten.
    watcher: crate::runtime::AbortOnDrop,
}

/// The stdio servers a run's broker session started, and how it starts
/// them.
pub struct McpServers {
    launcher: Arc<dyn Launcher>,
    running: tokio::sync::Mutex<Vec<Running>>,
}

impl McpServers {
    pub fn new(launcher: Arc<dyn Launcher>) -> Self {
        Self {
            launcher,
            running: tokio::sync::Mutex::new(Vec::new()),
        }
    }

    /// Start `spec`'s stdio servers for agent `agent`, register each one's
    /// principal with `broker`, and point the agent's `policy` at their
    /// pipes. If one fails to start, those already started for the agent
    /// are stopped.
    pub async fn start(
        &self,
        broker: &BrokerHandle,
        agent: &str,
        spec: &AgentSpec,
        policy: &mut AgentPolicy,
    ) -> Result<()> {
        for (server, mcp) in stdio_servers(spec) {
            let started = self.start_one(broker, agent, spec, server, mcp).await;
            let connection = match started {
                Ok(connection) => connection,
                Err(e) => {
                    self.stop(&broker.broker, Some(agent)).await;
                    return Err(e.context(format!("cannot start MCP server {server} of {agent}")));
                }
            };
            for granted in policy.mcp.iter_mut().filter(|s| s.name() == server) {
                *granted = granted.clone().with_connection(connection.clone());
            }
        }
        Ok(())
    }

    async fn start_one(
        &self,
        handle: &BrokerHandle,
        agent: &str,
        spec: &AgentSpec,
        server: &str,
        mcp: &McpServerSpec,
    ) -> Result<crate::network::broker::StdioConnection> {
        let broker = &handle.broker;
        let plan = plan(agent, spec, server, mcp)?;
        let mut policy = principal_policy(agent, server, mcp, spec.record)?;
        // Budgets are per run, as an agent's are.
        broker.usage().reset(&plan.principal)?;
        // Held until the principal is registered: its first requests wait
        // for it instead of being refused as an unknown source.
        let registration = broker.expect_registration();
        let launched = self.launcher.launch(&plan, handle).await?;
        policy.source_ips = vec![launched.source_ip.clone()];
        if let Err(e) = broker.try_register(policy).await {
            launched.process.stop(Duration::ZERO).await;
            return Err(e);
        }
        drop(registration);
        let connection = crate::network::broker::StdioConnection::new(
            &plan.principal,
            launched.stdin,
            launched.stdout,
        );
        let is_stopping = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stderr = tokio::spawn(forward_stderr(
            plan.principal.clone(),
            launched.stderr,
            std::io::stderr(),
        ));
        let watcher = tokio::spawn(report_exit(
            broker.clone(),
            plan.clone(),
            launched.process.clone(),
            is_stopping.clone(),
        ));
        tracing::info!(principal = %plan.principal, ip = %launched.source_ip, "MCP server started");
        self.running.lock().await.push(Running {
            agent: agent.to_string(),
            principal: plan.principal,
            connection: connection.clone(),
            process: launched.process,
            is_stopping,
            _stderr: crate::runtime::AbortOnDrop(stderr),
            watcher: crate::runtime::AbortOnDrop(watcher),
        });
        Ok(connection)
    }

    /// Stop the servers of `agent`, or every server: close each one's
    /// stdin and give it [`STOP_GRACE`] to exit, then SIGTERM and as long
    /// again, then kill it; and remove its principal from `broker`.
    pub async fn stop(&self, broker: &EgressBroker, agent: Option<&str>) {
        let stopping: Vec<Running> = {
            let mut running = self.running.lock().await;
            let (stop, keep) = running
                .drain(..)
                .partition(|r| agent.is_none_or(|a| r.agent == a));
            *running = keep;
            stop
        };
        for mut server in stopping {
            server
                .is_stopping
                .store(true, std::sync::atomic::Ordering::SeqCst);
            server.connection.close_stdin().await;
            let _ = tokio::time::timeout(STOP_GRACE, server.process.exited()).await;
            server.process.stop(STOP_GRACE).await;
            let _ = (&mut server.watcher.0).await;
            broker.unregister(&server.principal).await;
            tracing::info!(principal = %server.principal, "MCP server stopped");
        }
    }
}

/// Wait for a server to exit and, unless it was being stopped, report it:
/// it is not restarted.
async fn report_exit(
    broker: Arc<EgressBroker>,
    plan: ServerPlan,
    process: Arc<dyn ServerProcess>,
    is_stopping: Arc<std::sync::atomic::AtomicBool>,
) {
    let code = process.exited().await;
    if !is_stopping.load(std::sync::atomic::Ordering::SeqCst) {
        broker.report_mcp_server_exit(&plan.agent, &plan.server, code);
    }
}

#[cfg(test)]
mod tests;
