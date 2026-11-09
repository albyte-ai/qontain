//! `ContainerRuntime`: the runtime that starts agents on whichever backend
//! their isolation asks for, and holds what keeps them alive.
//!

use super::types::{AgentInspectInfo, AgentInstance, PortInfo};
use super::{Runtime, StartConfig};

use super::backend::{self, Backend};
use super::names::{Claim, NameReservation, NamesLock};
use super::paths::RuntimePaths;
use super::process::{ProcessIdentity, cgroup};
use super::reconcile;
use super::sandbox_registry::{SandboxRegistry, release};
use crate::spec::AgentName;
use crate::spec::AgentSpec;
use crate::spec::agent::{PortMapping, parse_port_args};
use crate::state::{AgentState, StateStore};
use anyhow::{Context, Result};
use async_trait::async_trait;
use nix::sys::signal::Signal;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// How long a force stop waits for the agent to be gone after SIGKILL.
const KILL_WAIT: Duration = Duration::from_secs(2);
/// How often a process with no sandbox here is polled while stopping.
const POLL: Duration = Duration::from_millis(50);

pub struct ContainerRuntime {
    #[cfg(feature = "docker")]
    docker: Option<qontain_docker::DockerBackend>,
    state: StateStore,
    paths: RuntimePaths,
    /// Live native and microVM sandboxes. Dropping one kills the agent and
    /// removes its veth, iptables rules, cgroup and root filesystem, so each
    /// lives until the agent is stopped.
    sandboxes: SandboxRegistry,
    /// What qontain holds for each docker agent: its network, published
    /// ports, broker listener and host firewall.
    #[cfg(feature = "docker")]
    docker_agents:
        std::sync::Mutex<std::collections::HashMap<String, backend::docker::DockerParts>>,
    reconciled: AtomicBool,
}

/// Whether a recorded agent is running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Liveness {
    Running,
    Exited,
    /// Its manager (docker) cannot be asked.
    Unknown,
}

fn is_docker(agent: &AgentState) -> bool {
    agent.pid == 0 || agent.isolation == "docker"
}

#[async_trait]
impl Runtime for ContainerRuntime {
    async fn start_agent(&self, spec: &AgentSpec, config: &StartConfig) -> Result<String> {
        let name = AgentName::parse(&config.name)?;
        tracing::info!(agent = %name, "Starting agent");
        if crate::mode::mock_runtime() {
            let id = uuid::Uuid::new_v4().to_string();
            tracing::info!("Mock start: name={name} id={id}");
            return Ok(id);
        }
        let choice = backend::choose(
            &spec.runtime.isolation,
            backend::Capabilities::current(),
            backend::downgrade_allowed(),
        )?;
        if choice.downgraded {
            eprintln!(
                "warning: agent {name} asked for isolation: microvm, which is not available \
                 here; running it with namespace isolation ({}=1)",
                backend::ALLOW_DOWNGRADE_ENV
            );
        }
        let ports = parse_port_args(&config.ports)?;
        let instance_id = uuid::Uuid::new_v4().simple().to_string();
        let attribution = attribution_for(choice.backend, &name);
        let reservation = self
            .claim_name(&name, &instance_id, attribution.map(|a| a.ip().to_string()))
            .await?;
        if let Some(usage) = &config.reset_usage {
            crate::state::usage::UsageStore::with_path(usage.clone())?.reset(name.as_str())?;
        }
        let template = AgentState {
            name: name.to_string(),
            image: spec.runtime.base.clone(),
            ports: ports.iter().map(PortMapping::pair).collect(),
            started_at: super::now_secs().to_string(),
            budget: spec.budget.clone(),
            instance_id: Some(instance_id),
            ..Default::default()
        };
        let id = self
            .start_on(choice.backend, spec, config, &ports, attribution, template)
            .await?;
        drop(reservation);
        Ok(id)
    }

    async fn stop_agent(&self, id_or_name: &str, force: bool, timeout: u64) -> Result<()> {
        tracing::info!(agent = %id_or_name, force, "Stopping agent");
        let record = self.state.get_agent(id_or_name)?;
        let key = record.as_ref().map_or(id_or_name, |a| a.id.as_str());
        let entry = self
            .sandboxes
            .take(key)
            .or_else(|| self.sandboxes.take(id_or_name));
        let grace = Duration::from_secs(timeout);

        if let Some(entry) = entry {
            if !force && entry.signal(Signal::SIGTERM) {
                entry.wait_exit(grace).await;
            }
            if entry.exit_status().is_none() {
                let killed = record
                    .as_ref()
                    .and_then(valid_cgroup)
                    .and_then(|cg| cgroup::kill(&cg))
                    .is_some();
                if !killed {
                    entry.signal(Signal::SIGKILL);
                }
                entry.wait_exit(KILL_WAIT).await;
            }
            if let Some(sandbox) = entry.take_sandbox() {
                release(sandbox).await;
            }
        } else if let Some(agent) = &record {
            if is_docker(agent) {
                self.stop_docker(agent, force, timeout).await;
            } else {
                stop_process(agent, force, grace).await;
            }
        } else {
            return self.stop_unrecorded(id_or_name, force, timeout).await;
        }

        if let Some(agent) = record {
            self.state.remove_agent(&agent.id)?;
        }
        Ok(())
    }

    async fn list_agents(&self, include_stopped: bool) -> Result<Vec<AgentInstance>> {
        let mut result = Vec::new();
        for agent in self.state.list_agents()? {
            let status = match self.liveness(&agent).await {
                Liveness::Running => "running",
                Liveness::Exited if include_stopped => "exited",
                Liveness::Unknown if include_stopped => "unknown",
                _ => continue,
            };
            result.push(AgentInstance {
                status: status.to_string(),
                ports: agent.ports.iter().copied().map(PortInfo::tcp).collect(),
                id: agent.id,
                name: agent.name,
                image: agent.image,
                started_at: agent.started_at,
            });
        }

        #[cfg(feature = "docker")]
        if let Some(docker) = &self.docker
            && let Ok(containers) = docker.list_running("managed-by=qontain").await
        {
            for c in containers {
                if !result.iter().any(|a| a.id == c.id || a.name == c.name) {
                    result.push(AgentInstance {
                        id: c.id,
                        name: c.name,
                        image: c.image,
                        status: c.status,
                        ports: vec![],
                        started_at: String::new(),
                    });
                }
            }
        }
        Ok(result)
    }

    async fn container_logs(&self, id_or_name: &str, tail: usize) -> Result<Vec<String>> {
        #[cfg(feature = "docker")]
        if let Some(docker) = &self.docker {
            return docker.logs(id_or_name, tail as u64).await;
        }
        let _ = tail;
        anyhow::bail!(
            "{id_or_name} is a docker agent, but docker is not available to this qontain \
             (built without the docker feature, or the daemon is unreachable)"
        )
    }

    async fn inspect(&self, id_or_name: &str) -> Result<AgentInspectInfo> {
        if let Some(agent) = self.state.get_agent(id_or_name)? {
            let status = match self.liveness(&agent).await {
                Liveness::Running => "running",
                Liveness::Exited => "stopped",
                Liveness::Unknown => "unknown",
            };
            return Ok(AgentInspectInfo {
                status: status.to_string(),
                ports: agent.ports.iter().copied().map(PortInfo::tcp).collect(),
                budget: agent.budget,
                id: agent.id,
                name: agent.name,
                image: agent.image,
                started_at: agent.started_at,
            });
        }

        #[cfg(feature = "docker")]
        if let Some(docker) = &self.docker {
            let info = docker.inspect_container(id_or_name).await?;
            return Ok(AgentInspectInfo {
                id: info.id,
                name: info.name,
                image: info.image,
                status: info.status,
                started_at: info.started_at,
                ports: vec![],
                budget: None,
            });
        }

        anyhow::bail!("No running agent found")
    }

    async fn attach(&self, container_id: &str) -> Result<()> {
        println!("(attached - press Ctrl+C to stop)");
        // Native and microVM agents write to this terminal directly; a docker
        // agent's output has to be fetched from the daemon.
        #[cfg(feature = "docker")]
        let _logs = match (&self.docker, self.state.get_agent(container_id)) {
            (Some(docker), Ok(Some(agent))) if is_docker(&agent) => {
                let docker = docker.clone();
                let id = agent.id;
                Some(super::AbortOnDrop(tokio::spawn(async move {
                    let _ = docker.stream_logs(&id).await;
                })))
            }
            _ => None,
        };
        let mut signals = super::signals::StopSignals::register()?;
        loop {
            tokio::select! {
                _ = signals.recv() => return Ok(()),
                _ = tokio::time::sleep(Duration::from_millis(500)) => {
                    if self.agent_exited(container_id).await {
                        return Ok(());
                    }
                }
            }
        }
    }

    fn agent_state(&self, id_or_name: &str) -> Result<Option<AgentState>> {
        self.state.get_agent(id_or_name)
    }

    /// Liveness that understands sandboxes held here (reaped as they exit),
    /// recorded processes (zombies and recycled pids are not running) and
    /// docker agents (asked of the daemon).
    async fn is_agent_running(&self, id_or_name: &str) -> Result<bool> {
        if let Some(entry) = self.sandboxes.get(id_or_name) {
            return Ok(entry.exit_status().is_none());
        }
        let Some(agent) = self.state.get_agent(id_or_name)? else {
            return Ok(false);
        };
        Ok(self.liveness(&agent).await == Liveness::Running)
    }

    /// Freeze the agent: its whole cgroup where it has one (a native
    /// agent's pid is only its init shim), else SIGSTOP. Docker agents
    /// cannot be paused yet.
    async fn pause_agent(&self, id_or_name: &str) -> Result<()> {
        self.set_paused(id_or_name, true).await
    }

    async fn resume_agent(&self, id_or_name: &str) -> Result<()> {
        self.set_paused(id_or_name, false).await
    }
}

/// Where a vsock VM's broker traffic is attributed.
#[cfg(krun_any)]
fn attribution_for(backend: Backend, name: &AgentName) -> Option<std::net::SocketAddr> {
    (backend == Backend::VsockVm).then(|| super::microvm::attribution_addr(name.as_str()))
}

#[cfg(not(krun_any))]
fn attribution_for(_backend: Backend, _name: &AgentName) -> Option<std::net::SocketAddr> {
    None
}

/// The agent's cgroup, if its record names one of qontain's.
fn valid_cgroup(agent: &AgentState) -> Option<std::path::PathBuf> {
    cgroup::validate(
        agent.cgroup_path.as_deref()?,
        std::path::Path::new(cgroup::QONTAIN_CGROUP_ROOT),
    )
}

/// Stop a recorded process this runtime holds no sandbox for (another
/// qontain process does), signalling it only while it is still the agent.
async fn stop_process(agent: &AgentState, force: bool, grace: Duration) {
    let process = ProcessIdentity::from_state(agent);
    if !force && process.signal(Signal::SIGTERM) {
        let deadline = tokio::time::Instant::now() + grace;
        while process.is_alive() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(POLL).await;
        }
    }
    if process.is_alive() {
        let killed = valid_cgroup(agent)
            .and_then(|cg| cgroup::kill(&cg))
            .is_some();
        if !killed {
            process.signal(Signal::SIGKILL);
        }
    }
}

impl ContainerRuntime {
    pub async fn new() -> Result<Self> {
        #[cfg_attr(not(feature = "docker"), allow(unused_mut))]
        let mut runtime = Self::with_paths(RuntimePaths::from_home()?)?;
        #[cfg(feature = "docker")]
        {
            runtime.docker = qontain_docker::DockerBackend::connect().await.ok();
            if runtime.docker.is_some() {
                tracing::info!("Docker backend connected");
            }
        }
        Ok(runtime)
    }

    /// A runtime over `paths`, without docker.
    pub fn with_paths(paths: RuntimePaths) -> Result<Self> {
        let state = StateStore::with_path(paths.state_file())?;
        Ok(Self::with_state_and_paths(state, paths))
    }

    /// A runtime over an existing state store, without docker.
    pub fn with_state(state: StateStore) -> Result<Self> {
        Ok(Self::with_state_and_paths(
            state,
            RuntimePaths::from_home()?,
        ))
    }

    fn with_state_and_paths(state: StateStore, paths: RuntimePaths) -> Self {
        Self {
            #[cfg(feature = "docker")]
            docker: None,
            state,
            paths,
            sandboxes: SandboxRegistry::default(),
            #[cfg(feature = "docker")]
            docker_agents: Default::default(),
            reconciled: AtomicBool::new(false),
        }
    }

    async fn start_on(
        &self,
        backend: Backend,
        spec: &AgentSpec,
        config: &StartConfig,
        ports: &[PortMapping],
        attribution: Option<std::net::SocketAddr>,
        template: AgentState,
    ) -> Result<String> {
        let _ = (spec, config, ports, attribution, &template);
        match backend {
            #[cfg(feature = "docker")]
            Backend::Docker => {
                let docker = self.docker.as_ref().context(
                    "isolation: container needs Docker, and the daemon is not available",
                )?;
                let (state, guard) =
                    backend::docker::start(docker, spec, config, ports, template).await?;
                let id = state.id.clone();
                if let Err(e) = self.state.register_agent(state) {
                    guard.teardown().await;
                    return Err(e);
                }
                self.docker_agents
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(id.clone(), guard.defuse());
                Ok(id)
            }
            #[cfg(krun_any)]
            Backend::VsockVm => {
                let attribution = attribution.context("vsock VMs are attributed by address")?;
                let (state, sandbox) = backend::vsock_vm::start(
                    spec,
                    config,
                    ports,
                    &self.paths,
                    attribution,
                    template,
                )
                .await?;
                self.hold(state, sandbox).await
            }
            #[cfg(native_sandbox)]
            Backend::Native { vm } => {
                let (state, sandbox) =
                    backend::native::start(spec, config, ports, &self.paths, vm, template).await?;
                self.hold(state, sandbox).await
            }
            #[allow(unreachable_patterns)]
            other => anyhow::bail!("backend {other:?} is not built in"),
        }
    }

    /// Record a started sandbox and keep it alive.
    #[cfg(any(native_sandbox, krun_any))]
    async fn hold(
        &self,
        state: AgentState,
        sandbox: super::sandbox_registry::Sandbox,
    ) -> Result<String> {
        let id = state.id.clone();
        let name = state.name.clone();
        if let Err(e) = self.state.register_agent(state) {
            release(sandbox).await;
            return Err(e);
        }
        self.sandboxes.insert(&id, &name, sandbox);
        Ok(id)
    }

    /// Claim `name` for a starting agent: refuse a name a live agent (or a
    /// live start) holds, and an attribution address a live agent uses.
    /// Checked and claimed under the runtime-wide names lock.
    async fn claim_name(
        &self,
        name: &AgentName,
        instance_id: &str,
        attribution: Option<String>,
    ) -> Result<NameReservation> {
        let run_root = self.paths.run_root();
        let lock = {
            let run_root = run_root.clone();
            tokio::task::spawn_blocking(move || NamesLock::acquire(&run_root)).await??
        };
        if !self.reconciled.swap(true, Ordering::SeqCst) {
            self.reconcile_locked().await;
        }

        let mut live = Vec::new();
        for agent in self.state.list_agents()? {
            if self.liveness(&agent).await == Liveness::Exited {
                if agent.name == name.as_str() {
                    self.forget(&agent).await;
                }
                continue;
            }
            anyhow::ensure!(
                agent.name != name.as_str(),
                "an agent named {name} is already running (id {}); stop it first or choose \
                 another name",
                agent.id
            );
            live.push(agent);
        }
        if let Some(claim) = NameReservation::live_claim(&run_root, name.as_str()) {
            anyhow::bail!(
                "an agent named {name} is already starting (qontain pid {}); choose another name",
                claim.pid
            );
        }
        if let Some(addr) = &attribution {
            let claims = NameReservation::live_claims(&run_root);
            let in_use = live
                .iter()
                .filter_map(|a| Some((a.name.as_str(), a.container_ip.as_deref()?)))
                .chain(
                    claims
                        .iter()
                        .filter_map(|(n, c)| Some((n.as_str(), c.attribution.as_deref()?))),
                );
            super::names::ensure_unique_attribution(name.as_str(), addr, in_use)?;
        }

        let me = ProcessIdentity::capture(std::process::id());
        let reservation = NameReservation::create(
            &run_root,
            name,
            &Claim {
                pid: me.pid,
                start_time: me.start_time,
                instance_id: instance_id.to_string(),
                attribution,
            },
        )?;
        drop(lock);
        Ok(reservation)
    }

    /// Prune dead agents' records and sweep host resources no live agent
    /// owns. Call with the names lock held.
    async fn reconcile_locked(&self) {
        let Ok(agents) = self.state.list_agents() else {
            return;
        };
        let mut live = Vec::new();
        let mut dead = Vec::new();
        for agent in agents {
            if self.liveness(&agent).await == Liveness::Exited {
                let _ = self.state.remove_agent(&agent.id);
                dead.push(agent);
            } else {
                live.push(agent);
            }
        }
        let run_root = self.paths.run_root();
        let live = reconcile::Live::collect(&live, &run_root);
        let _ =
            tokio::task::spawn_blocking(move || reconcile::sweep(&run_root, &live, &dead)).await;
    }

    /// Drop a dead agent's record and what its crashed run left behind.
    async fn forget(&self, agent: &AgentState) {
        let _ = self.state.remove_agent(&agent.id);
        #[cfg(native_sandbox)]
        if !is_docker(agent) {
            let name = agent.name.clone();
            let _ =
                tokio::task::spawn_blocking(move || qontain_native::cleanup_orphaned_veth(&name))
                    .await;
        }
    }

    async fn liveness(&self, agent: &AgentState) -> Liveness {
        if let Some(entry) = self.sandboxes.get(&agent.id) {
            return if entry.exit_status().is_none() {
                Liveness::Running
            } else {
                Liveness::Exited
            };
        }
        if !is_docker(agent) {
            return if ProcessIdentity::from_state(agent).is_alive() {
                Liveness::Running
            } else {
                Liveness::Exited
            };
        }
        #[cfg(feature = "docker")]
        if let Some(docker) = &self.docker {
            return match docker.inspect_container(&agent.id).await {
                Ok(info) if info.status.to_lowercase().contains("running") => Liveness::Running,
                Ok(_) => Liveness::Exited,
                Err(_) => Liveness::Exited,
            };
        }
        Liveness::Unknown
    }

    async fn agent_exited(&self, id: &str) -> bool {
        !self.is_agent_running(id).await.unwrap_or(false)
    }

    async fn set_paused(&self, id_or_name: &str, paused: bool) -> Result<()> {
        let agent = self
            .state
            .get_agent(id_or_name)?
            .with_context(|| format!("agent {id_or_name} not found"))?;
        anyhow::ensure!(
            !is_docker(&agent),
            "docker agent {} cannot be paused yet",
            agent.name
        );
        if let Some(cg) = valid_cgroup(&agent) {
            return tokio::task::spawn_blocking(move || cgroup::freeze(&cg, paused)).await?;
        }
        let signal = if paused {
            Signal::SIGSTOP
        } else {
            Signal::SIGCONT
        };
        let sent = match self.sandboxes.get(&agent.id) {
            Some(entry) => entry.signal(signal),
            None => ProcessIdentity::from_state(&agent).signal(signal),
        };
        anyhow::ensure!(sent, "agent {} is not running", agent.name);
        Ok(())
    }

    #[cfg_attr(not(feature = "docker"), allow(unused_variables))]
    async fn stop_docker(&self, agent: &AgentState, force: bool, timeout: u64) {
        #[cfg(feature = "docker")]
        if let Some(docker) = &self.docker {
            if force {
                let _ = docker.kill(&agent.id).await;
            } else {
                let _ = docker.stop(&agent.id, timeout as i64).await;
            }
            let parts = self
                .docker_agents
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&agent.id);
            // Without the parts (another process started it), remove what
            // a docker start creates: its container and its network.
            let parts = parts.unwrap_or_else(|| backend::docker::DockerParts {
                container: Some(agent.id.clone()),
                network: Some(format!("qontain-{}", agent.name)),
                ..Default::default()
            });
            parts.teardown(docker).await;
        }
    }

    #[cfg_attr(not(feature = "docker"), allow(unused_variables))]
    async fn stop_unrecorded(&self, id_or_name: &str, force: bool, timeout: u64) -> Result<()> {
        #[cfg(feature = "docker")]
        if let Some(docker) = &self.docker {
            if force {
                docker.kill(id_or_name).await?;
            } else {
                docker.stop(id_or_name, timeout as i64).await?;
            }
            return Ok(());
        }
        anyhow::bail!("Agent '{id_or_name}' not found")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::sandbox_registry::{ChildProcess, Sandbox};

    fn runtime() -> (ContainerRuntime, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let runtime = ContainerRuntime::with_paths(RuntimePaths::new(dir.path())).unwrap();
        (runtime, dir)
    }

    fn record(id: &str, name: &str, pid: u32) -> AgentState {
        AgentState {
            id: id.into(),
            name: name.into(),
            image: "img".into(),
            pid,
            pid_start_time: ProcessIdentity::capture(pid).start_time,
            isolation: "native".into(),
            ..Default::default()
        }
    }

    fn sleeper() -> std::process::Child {
        std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap()
    }

    #[tokio::test]
    async fn stop_releases_a_sandbox_whose_record_is_gone() {
        let (runtime, _dir) = runtime();
        let child = sleeper();
        let pid = child.id();
        runtime
            .sandboxes
            .insert("id-1", "orphan", Sandbox::new(ChildProcess::new(child)));
        runtime.stop_agent("orphan", false, 5).await.unwrap();
        assert!(
            runtime.sandboxes.get("id-1").is_none(),
            "sandbox still held"
        );
        #[cfg(target_os = "linux")]
        assert!(
            !std::path::Path::new(&format!("/proc/{pid}")).exists(),
            "agent still running or unreaped"
        );
        let _ = pid;
    }

    #[tokio::test]
    async fn an_exited_sandbox_is_not_running_and_stops_at_once() {
        let (runtime, _dir) = runtime();
        let child = sleeper();
        let pid = child.id();
        runtime
            .state
            .register_agent(record("id-2", "quitter", pid))
            .unwrap();
        runtime
            .sandboxes
            .insert("id-2", "quitter", Sandbox::new(ChildProcess::new(child)));
        assert!(runtime.is_agent_running("quitter").await.unwrap());
        nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as i32), Signal::SIGKILL).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while runtime.is_agent_running("quitter").await.unwrap() {
            assert!(std::time::Instant::now() < deadline, "exit never noticed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let started = std::time::Instant::now();
        runtime.stop_agent("quitter", false, 5).await.unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
        assert!(runtime.state.get_agent("quitter").unwrap().is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_zombie_is_not_counted_as_running() {
        let (runtime, _dir) = runtime();
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let agent = record("id-3", "zombie", child.id());
        runtime.state.register_agent(agent).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while super::super::process::proc_stat(child.id()).is_some_and(|s| s.state != 'Z') {
            assert!(std::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!runtime.is_agent_running("zombie").await.unwrap());
        assert!(runtime.list_agents(false).await.unwrap().is_empty());
        let all = runtime.list_agents(true).await.unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].status, "exited");
        let started = std::time::Instant::now();
        runtime.stop_agent("zombie", false, 5).await.unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "waited on a zombie"
        );
        child.wait().unwrap();
    }

    #[tokio::test]
    async fn listing_does_not_prune_state() {
        let (runtime, _dir) = runtime();
        runtime
            .state
            .register_agent(record("dead", "dead", u32::MAX - 1))
            .unwrap();
        assert!(runtime.list_agents(false).await.unwrap().is_empty());
        assert!(runtime.inspect("dead").await.is_ok());
        assert!(runtime.state.get_agent("dead").unwrap().is_some());
    }

    #[tokio::test]
    async fn inspect_reports_the_recorded_budget() {
        let (runtime, _dir) = runtime();
        let mut agent = record("b", "budgeted", std::process::id());
        agent.budget = Some(crate::spec::Budget {
            max_tokens: Some(10),
            max_cost_usd: None,
            max_duration_secs: None,
            max_tool_calls: None,
            max_concurrent_requests: None,
            on_exceed: Default::default(),
            ..Default::default()
        });
        runtime.state.register_agent(agent).unwrap();
        let info = runtime.inspect("budgeted").await.unwrap();
        assert_eq!(info.status, "running");
        assert_eq!(info.budget.unwrap().max_tokens, Some(10));
    }

    #[tokio::test]
    async fn pausing_a_recorded_process_stops_and_continues_it() {
        let (runtime, _dir) = runtime();
        let mut child = sleeper();
        runtime
            .state
            .register_agent(record("p", "pausey", child.id()))
            .unwrap();
        // Signals are delivered asynchronously: wait for the state change.
        let pid = child.id();
        let reaches = |stopped: bool| async move {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while std::time::Instant::now() < deadline {
                let state = super::super::process::proc_stat(pid).map(|s| s.state);
                if cfg!(not(target_os = "linux")) || (state == Some('T')) == stopped {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            false
        };
        runtime.pause_agent("pausey").await.unwrap();
        assert!(reaches(true).await, "not stopped");
        runtime.resume_agent("pausey").await.unwrap();
        assert!(reaches(false).await, "not continued");
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[tokio::test]
    async fn docker_agents_cannot_be_paused_yet() {
        let (runtime, _dir) = runtime();
        let mut agent = record("d", "dockerish", 0);
        agent.isolation = "docker".into();
        runtime.state.register_agent(agent).unwrap();
        let err = runtime.pause_agent("dockerish").await.unwrap_err();
        assert!(err.to_string().contains("cannot be paused"), "{err}");
    }

    #[tokio::test]
    async fn a_name_held_by_a_live_agent_is_refused() {
        let (runtime, _dir) = runtime();
        runtime
            .state
            .register_agent(record("held", "worker", std::process::id()))
            .unwrap();
        let name = AgentName::parse("worker").unwrap();
        let err = runtime.claim_name(&name, "i", None).await.unwrap_err();
        assert!(err.to_string().contains("already running"), "{err}");
        // The live agent's record is untouched.
        assert!(runtime.state.get_agent("held").unwrap().is_some());
    }

    #[tokio::test]
    async fn a_refused_duplicate_start_leaves_the_live_agents_usage_alone() {
        let (runtime, dir) = runtime();
        runtime
            .state
            .register_agent(record("held", "worker", std::process::id()))
            .unwrap();
        let usage_file = dir.path().join("usage.json");
        let usage = crate::state::usage::UsageStore::with_path(usage_file.clone()).unwrap();
        usage.record("worker", 100, 50, 0.25, 0, 0).unwrap();
        usage.flush().unwrap();
        let spec = AgentSpec::parse(
            "name: worker\nversion: \"1\"\nruntime:\n  base: alpine\n  isolation: container\n\
             model: none\nentrypoint: a\n",
        )
        .unwrap();
        let config = StartConfig {
            name: "worker".into(),
            ports: vec![],
            env: vec![],
            network: None,
            broker: None,
            reset_usage: Some(usage_file.clone()),
        };
        let err = runtime.start_agent(&spec, &config).await.unwrap_err();
        assert!(err.to_string().contains("already running"), "{err}");
        let fresh = crate::state::usage::UsageStore::with_path(usage_file).unwrap();
        assert_eq!(fresh.get("worker").unwrap().total_tokens(), 150);
        assert_eq!(usage.get("worker").unwrap().cost_usd, 0.25);
    }

    #[tokio::test]
    async fn a_dead_agents_name_can_be_reused() {
        let (runtime, _dir) = runtime();
        runtime
            .state
            .register_agent(record("gone", "worker", u32::MAX - 1))
            .unwrap();
        let name = AgentName::parse("worker").unwrap();
        let claim = runtime.claim_name(&name, "i", None).await.unwrap();
        assert!(runtime.state.get_agent("gone").unwrap().is_none());
        // A second start of the same name while the first is starting.
        let err = runtime.claim_name(&name, "j", None).await.unwrap_err();
        assert!(err.to_string().contains("already starting"), "{err}");
        drop(claim);
        assert!(runtime.claim_name(&name, "k", None).await.is_ok());
    }

    #[tokio::test]
    async fn a_live_agents_attribution_address_is_not_reused() {
        let (runtime, _dir) = runtime();
        let mut agent = record("vm", "first", std::process::id());
        agent.container_ip = Some("0.77.1.1".into());
        runtime.state.register_agent(agent).unwrap();
        let name = AgentName::parse("second").unwrap();
        let err = runtime
            .claim_name(&name, "i", Some("0.77.1.1".into()))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("agent first already uses"),
            "{err}"
        );
        assert!(
            runtime
                .claim_name(&name, "i", Some("0.77.1.2".into()))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn the_first_start_reconciles_dead_agents_but_not_live_ones() {
        let (runtime, dir) = runtime();
        runtime
            .state
            .register_agent(record("dead", "dead", u32::MAX - 1))
            .unwrap();
        runtime
            .state
            .register_agent(record("live", "live", std::process::id()))
            .unwrap();
        let paths = RuntimePaths::new(dir.path());
        for name in ["dead", "live"] {
            std::fs::create_dir_all(paths.run_dir(name)).unwrap();
        }
        let _claim = runtime
            .claim_name(&AgentName::parse("new").unwrap(), "i", None)
            .await
            .unwrap();
        assert!(runtime.state.get_agent("dead").unwrap().is_none());
        assert!(runtime.state.get_agent("live").unwrap().is_some());
        assert!(!paths.run_dir("dead").exists());
        assert!(paths.run_dir("live").exists());
    }

    #[tokio::test]
    async fn invalid_names_are_rejected_before_anything_starts() {
        let (runtime, dir) = runtime();
        let spec = AgentSpec::parse(
            "name: a\nversion: \"1\"\nruntime:\n  base: alpine\nmodel: none\nentrypoint: a\n",
        )
        .unwrap();
        for bad in ["../escape", "-rf", "a/b", "UPPER", ""] {
            let config = StartConfig {
                name: bad.into(),
                ports: vec![],
                env: vec![],
                network: None,
                broker: None,
                reset_usage: None,
            };
            let err = runtime.start_agent(&spec, &config).await.unwrap_err();
            assert!(
                err.to_string().to_lowercase().contains("agent name"),
                "{bad}: {err}"
            );
        }
        assert!(
            !dir.path().join("run").exists(),
            "a start got past validation"
        );
    }
}
