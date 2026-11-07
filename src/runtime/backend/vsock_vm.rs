//! A vsock-only microVM run as a plain child process: the only microVM path
//! on macOS, and opt-in on Linux (QONTAIN_MICROVM_NETWORK=vsock). The guest
//! has no network device; `qontain-guest` relays the broker and published
//! ports over vsock.

use super::vsock_plan::{self, Volume};
use crate::runtime::microvm;
use crate::runtime::paths::RuntimePaths;
use crate::runtime::port_forward::{PortForwarder, Target};
use crate::runtime::ports::PortMapping;
use crate::runtime::rootfs::AgentRoot;
use crate::runtime::sandbox_registry::{BlockingDrop, ChildProcess, Sandbox, release};
use crate::runtime::{AbortOnDrop, StartConfig, agent_env};
use crate::spec::AgentSpec;
use crate::state::AgentState;
use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

pub(crate) async fn start(
    spec: &AgentSpec,
    config: &StartConfig,
    ports: &[PortMapping],
    paths: &RuntimePaths,
    attribution: SocketAddr,
    mut state: AgentState,
) -> Result<(AgentState, Sandbox)> {
    anyhow::ensure!(
        microvm::microvm_supported(),
        "isolation: microvm needs a hypervisor (/dev/kvm on Linux)"
    );
    let (memory_mb, vcpus) = match crate::runtime::isolation::IsolationBackend::from_spec(spec)? {
        crate::runtime::isolation::IsolationBackend::MicroVM(vm) => (vm.memory_mb, vm.vcpus),
        _ => anyhow::bail!("not a microVM spec"),
    };
    let image_store = qontain_oci::ImageStore::new(&paths.images())?;
    let image = image_store.pull(&spec.runtime.base).await?;
    let image_env = qontain_oci::ImageStore::image_env(&image);

    let run_dir = paths.run_dir(&config.name);
    let root = BlockingDrop::new({
        let (image, run_dir) = (image.clone(), run_dir.clone());
        tokio::task::spawn_blocking(move || -> Result<AgentRoot> {
            let root = AgentRoot::prepare(&image, &run_dir)?;
            install_guest_helper(root.path())?;
            Ok(root)
        })
        .await??
    });

    // What the sandbox releases after the VMM is gone, in this order.
    let mut held: BlockingDrop<Vec<Box<dyn Send>>> = BlockingDrop::new(Vec::new());
    if let Some(broker) = &config.broker {
        let socket = vsock_plan::broker_socket(&run_dir);
        let _ = std::fs::remove_file(&socket);
        let listener = broker.broker.bind_unix(&socket, attribution).await?;
        held.get_mut()
            .push(Box::new(AbortOnDrop(tokio::spawn(async move {
                if let Err(e) = listener.serve().await {
                    tracing::error!(error = %e, "Egress broker unix listener exited");
                }
            }))));
        held.get_mut().push(Box::new(SocketFile(socket)));
    }

    let volumes: Vec<Volume> = spec
        .volumes
        .iter()
        .map(|v| {
            let (host, guest, read_only) = crate::spec::agent::parse_volume(v);
            Volume {
                host,
                guest,
                read_only,
            }
        })
        .collect();
    let plan = vsock_plan::plan(
        &run_dir,
        config.broker.is_some(),
        &volumes,
        ports,
        &spec.entrypoint,
    );
    for (_, socket) in &plan.forwards {
        let _ = std::fs::remove_file(socket);
    }
    let env = agent_env::with_image_env(
        image_env,
        agent_env::agent_env(
            &config.env,
            &spec.env,
            config.broker.as_ref().map(|_| microvm::BROKER_GUEST_URL),
        ),
    );
    let launch = microvm::VmLaunch {
        vcpus: vcpus.min(u32::from(u8::MAX)) as u8,
        memory_mb,
        root_path: root.get().path().to_string_lossy().into_owned(),
        workdir: spec.workdir.clone().unwrap_or_else(|| "/".to_string()),
        exec_path: microvm::GUEST_HELPER_PATH.to_string(),
        args: plan.helper_args,
        env,
        ports: vec![],
        volumes: vec![],
        vsock_ports: Some(
            plan.vsock
                .iter()
                .map(|p| microvm::VsockMapping {
                    port: p.port,
                    host_socket: p.host_socket.to_string_lossy().into_owned(),
                    host_connects: p.host_connects,
                })
                .collect(),
        ),
        writable: plan.writable,
        shares: plan.shares,
        sandbox: microvm::sandbox_requested(),
    };

    let limits = VmmLimits::create(&config.name, memory_mb, vcpus);
    let mut command = launch.command()?;
    confine_vmm(&mut command, limits.as_ref())?;
    // Spawned from the spawner thread: PR_SET_PDEATHSIG fires when the
    // forking thread exits, so it must be one that lives as long as we do.
    let child = crate::runtime::spawner::on_spawner(move || command.spawn())
        .await?
        .context("cannot start the microVM")?;
    let pid = child.id();
    let mut sandbox = Sandbox::new(ChildProcess::new(child));
    let forwards: Vec<(u16, Target)> = plan
        .forwards
        .into_iter()
        .map(|(host, socket)| (host, Target::Unix(socket)))
        .collect();
    let published = PortForwarder::start_targets(&forwards).await;
    sandbox.resources = held.into_inner();
    if let Some(limits) = limits {
        state.cgroup_path = Some(limits.path().to_string_lossy().into_owned());
        sandbox.hold(limits);
    }
    sandbox.hold(root.into_inner());
    match published {
        Ok(published) => sandbox.resources.insert(0, Box::new(published)),
        Err(e) => {
            release(sandbox).await;
            return Err(e);
        }
    }

    state.id = pid.to_string();
    state.pid = pid;
    state.pid_start_time = crate::runtime::process::ProcessIdentity::capture(pid).start_time;
    state.isolation = "microvm".to_string();
    state.container_ip = Some(attribution.ip().to_string());
    tracing::info!(agent = %config.name, pid, "Agent started in a vsock-only microVM");
    Ok((state, sandbox))
}

/// Write the guest helper into the agent's own root, never the cache.
fn install_guest_helper(root: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let helper = root.join(microvm::GUEST_HELPER_PATH.trim_start_matches('/'));
    std::fs::create_dir_all(helper.parent().expect("helper path has a parent"))?;
    std::fs::copy(microvm::guest_helper()?, &helper)
        .with_context(|| format!("cannot install {}", helper.display()))?;
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755))?;
    Ok(())
}

/// Unlinks the broker socket once its listener is gone.
struct SocketFile(PathBuf);

impl Drop for SocketFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The VMM's cgroup on Linux, with the agent's limits plus headroom for the
/// VMM itself. Needs root; without it the VMM runs unconfined, with a
/// warning.
#[cfg(krun_sandbox)]
struct VmmLimits(qontain_native::cgroup::Cgroup);

#[cfg(krun_sandbox)]
impl VmmLimits {
    fn create(agent: &str, memory_mb: u32, vcpus: u32) -> Option<Self> {
        if !nix::unistd::geteuid().is_root() {
            eprintln!(
                "warning: not running as root, so microVM agent {agent} runs without cgroup \
                 limits; run qontain with sudo to apply them"
            );
            return None;
        }
        let limits = qontain_native::cgroup::CgroupLimits {
            memory_bytes: (u64::from(memory_mb) + u64::from(super::VMM_MEMORY_OVERHEAD_MB))
                * 1024
                * 1024,
            cpu_quota_us: u64::from(vcpus) * 100_000,
            cpu_period_us: 100_000,
            pids_max: 1024,
            io_max_read_bps: None,
            io_max_write_bps: None,
            io_devices: Vec::new(),
        };
        match qontain_native::cgroup::Cgroup::create(&format!("vm-{agent}"), &limits) {
            Ok(cgroup) => Some(Self(cgroup)),
            Err(e) => {
                eprintln!("warning: microVM agent {agent} runs without cgroup limits: {e}");
                None
            }
        }
    }

    fn path(&self) -> &Path {
        self.0.path()
    }
}

#[cfg(not(krun_sandbox))]
struct VmmLimits(std::convert::Infallible);

#[cfg(not(krun_sandbox))]
impl VmmLimits {
    fn create(_agent: &str, _memory_mb: u32, _vcpus: u32) -> Option<Self> {
        None
    }

    fn path(&self) -> &Path {
        match self.0 {}
    }
}

/// Put the VMM in its own process group (a terminal's Ctrl+C is ours to
/// handle, not the VMM's), make it die with us, and on Linux move it into
/// its cgroup before it runs anything.
fn confine_vmm(command: &mut std::process::Command, limits: Option<&VmmLimits>) -> Result<()> {
    use std::os::unix::process::CommandExt;
    command.process_group(0);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        let procs = limits
            .map(|l| std::ffi::CString::new(l.path().join("cgroup.procs").as_os_str().as_bytes()))
            .transpose()?;
        // Only async-signal-safe calls between fork and exec.
        unsafe {
            command.pre_exec(move || {
                use nix::libc;
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() == 1 {
                    return Err(std::io::Error::other("parent exited"));
                }
                if let Some(procs) = &procs {
                    let fd = libc::open(procs.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                    if fd < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    let written = libc::write(fd, b"0".as_ptr().cast(), 1);
                    libc::close(fd);
                    if written != 1 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = limits;
    Ok(())
}
