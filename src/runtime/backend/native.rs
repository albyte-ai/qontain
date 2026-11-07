//! The native namespace sandbox (qontain-native), optionally booting a TSI
//! microVM inside it.

use crate::runtime::paths::RuntimePaths;
use crate::runtime::port_forward::PortForwarder;
use crate::runtime::ports::{self, PortMapping};
use crate::runtime::rootfs::UpperDir;
use crate::runtime::sandbox_registry::{BlockingDrop, Sandbox, release};
use crate::runtime::{StartConfig, agent_env};
use crate::spec::AgentSpec;
use crate::state::AgentState;
use anyhow::Result;

pub(crate) async fn start(
    spec: &AgentSpec,
    config: &StartConfig,
    ports: &[PortMapping],
    paths: &RuntimePaths,
    use_vm: bool,
    mut state: AgentState,
) -> Result<(AgentState, Sandbox)> {
    anyhow::ensure!(
        nix::unistd::geteuid().is_root(),
        "the native sandbox and microVMs on Linux need root (cgroups, network \
         namespaces and iptables): run qontain with sudo"
    );
    let (memory_mb, cpus) = match crate::runtime::isolation::IsolationBackend::from_spec(spec)? {
        crate::runtime::isolation::IsolationBackend::MicroVM(vm) => (vm.memory_mb, vm.vcpus as f32),
        crate::runtime::isolation::IsolationBackend::Container(c) => (c.memory_mb, c.cpus),
        crate::runtime::isolation::IsolationBackend::Wasm => {
            anyhow::bail!("the native sandbox cannot run wasm agents")
        }
    };

    let image_store = qontain_oci::ImageStore::new(&paths.images())?;
    let rootfs = image_store.pull(&spec.runtime.base).await?;
    let broker_url = format!("http://{}", qontain_native::BROKER_VIRTUAL_IP);
    let env = agent_env::with_image_env(
        qontain_oci::ImageStore::image_env(&rootfs),
        agent_env::agent_env(
            &config.env,
            &spec.env,
            config.broker.as_ref().map(|_| broker_url.as_str()),
        ),
    );

    // The sandbox crate is getting a read-only image root with a per-agent
    // overlay upper; this is that upper, passed to it once the API exists.
    let upper = BlockingDrop::new({
        let run_dir = paths.run_dir(&config.name);
        tokio::task::spawn_blocking(move || UpperDir::create(&run_dir)).await??
    });

    let root_path = rootfs.to_string_lossy().into_owned();
    let pairs = ports::pairs(ports);
    let vmm = vmm_launch(use_vm, &root_path, spec, memory_mb, &env, &pairs)?;
    let cgroup_memory_mb = if vmm.is_some() {
        memory_mb + super::VMM_MEMORY_OVERHEAD_MB
    } else {
        memory_mb
    };
    let native_config = qontain_native::NativeContainerConfig {
        name: config.name.clone(),
        root_path,
        entrypoint: spec.entrypoint.clone(),
        args: vec![],
        env,
        workdir: spec.workdir.clone().unwrap_or_else(|| "/".to_string()),
        memory_bytes: u64::from(cgroup_memory_mb) * 1024 * 1024,
        cpu_millicores: (cpus * 1000.0) as u32,
        pids_max: 256,
        ports: pairs.clone(),
        volumes: spec
            .volumes
            .iter()
            .map(|v| crate::spec::agent::parse_volume(v))
            .collect(),
        allowed_outbound: spec.permissions.network.direct.clone(),
        broker_port: config.broker.as_ref().map(|b| b.port),
        vmm,
    };

    // Forks, waits on pipes and runs ip/iptables, so not on an async
    // worker; and the sandbox's PR_SET_PDEATHSIG is tied to the forking
    // thread, so not on a short-lived blocking-pool thread either.
    let container = crate::runtime::spawner::on_spawner(move || {
        qontain_native::NativeContainer::start(&native_config)
    })
    .await??;
    let pid = container.pid;
    let cgroup = container.cgroup.path().to_string_lossy().into_owned();
    let container_ip = container.container_ip().to_string();
    let mut sandbox = Sandbox::new(container);
    let published = match container_ip.parse() {
        Ok(ip) => PortForwarder::start(ip, &pairs).await,
        Err(e) => Err(anyhow::anyhow!("sandbox address {container_ip}: {e}")),
    };
    match published {
        Ok(published) => sandbox.hold(published),
        Err(e) => {
            release(sandbox).await;
            return Err(e);
        }
    }
    sandbox.hold(upper.into_inner());

    state.id = pid.to_string();
    state.pid = pid;
    state.pid_start_time = crate::runtime::process::ProcessIdentity::capture(pid).start_time;
    state.isolation = if use_vm { "microvm" } else { "native" }.to_string();
    state.cgroup_path = Some(cgroup);
    state.container_ip = Some(container_ip);
    tracing::info!(agent = %config.name, pid, "Agent started natively");
    Ok((state, sandbox))
}

#[cfg(krun_sandbox)]
fn vmm_launch(
    use_vm: bool,
    root_path: &str,
    spec: &AgentSpec,
    memory_mb: u32,
    env: &[String],
    ports: &[(u16, u16)],
) -> Result<Option<qontain_native::VmmLaunch>> {
    if !use_vm {
        return Ok(None);
    }
    let launch = crate::runtime::microvm::VmLaunch {
        vcpus: (spec.runtime.resources.cpus.ceil() as u8).max(1),
        memory_mb,
        root_path: root_path.to_string(),
        workdir: spec.workdir.clone().unwrap_or_else(|| "/".to_string()),
        exec_path: spec.entrypoint.clone(),
        args: vec![],
        env: env.to_vec(),
        ports: ports.iter().map(|&(_, guest)| guest).collect(),
        volumes: vec![],
        vsock_ports: None,
        shares: vec![],
        sandbox: false,
        writable: vec![],
    };
    launch.into_vmm().map(Some)
}

#[cfg(not(krun_sandbox))]
fn vmm_launch(
    use_vm: bool,
    _root_path: &str,
    _spec: &AgentSpec,
    _memory_mb: u32,
    _env: &[String],
    _ports: &[(u16, u16)],
) -> Result<Option<qontain_native::VmmLaunch>> {
    anyhow::ensure!(!use_vm, "this build has no microVM support");
    Ok(None)
}
