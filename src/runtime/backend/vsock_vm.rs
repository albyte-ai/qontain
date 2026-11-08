//! A vsock-only microVM: the only microVM path on macOS, and opt-in on
//! Linux (QONTAIN_MICROVM_NETWORK=vsock). The guest has no network device;
//! `qontain-guest` relays the broker and published ports over vsock.
//!
//! On Linux the VMM runs in qontain-native's sandbox, confined like the TSI
//! VMM and more: its own user namespace and unprivileged host uid, no
//! network at all (an empty network namespace), a cgroup, a minimal root
//! holding only the agent's root, its sockets, its volumes (read-only ones
//! bound read-only, so a guest that gains root still cannot write them),
//! the shared libraries and /dev/kvm, Landlock where the kernel has it,
//! and the VMM's own seccomp filter. On macOS it is a plain child process,
//! under a sandbox profile unless QONTAIN_MACOS_SANDBOX=0.

use super::vsock_plan::{self, Volume, VsockPlan};
use crate::runtime::microvm;
use crate::runtime::paths::RuntimePaths;
use crate::runtime::port_forward::{PortForwarder, Target};
use crate::runtime::rootfs::AgentRoot;
use crate::runtime::sandbox_registry::{BlockingDrop, Sandbox, release};
use crate::runtime::{AbortOnDrop, StartConfig, agent_env};
use crate::spec::AgentSpec;
use crate::spec::agent::{PortMapping, VolumeMount};
use crate::state::AgentState;
use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

/// How the VMM sees the host's files on this platform.
#[cfg(krun_sandbox)]
const VIEW: vsock_plan::VmmView = vsock_plan::VmmView::Minimal;
#[cfg(not(krun_sandbox))]
const VIEW: vsock_plan::VmmView = vsock_plan::VmmView::Host;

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
    #[cfg(krun_sandbox)]
    anyhow::ensure!(
        nix::unistd::geteuid().is_root(),
        "vsock microVMs on Linux run their VMM in the native sandbox, which needs root \
         (namespaces, cgroups and a dedicated uid): run qontain with sudo"
    );
    let (memory_mb, vcpus) = match crate::runtime::isolation::IsolationBackend::from_spec(spec)? {
        crate::runtime::isolation::IsolationBackend::MicroVM(vm) => (vm.memory_mb, vm.vcpus),
        _ => anyhow::bail!("not a microVM spec"),
    };
    let image_store = qontain_oci::ImageStore::new(&paths.images())?;
    let pulled = crate::runtime::image::pull_base(&image_store, &spec.runtime.base).await?;
    let (image, image_env) = (pulled.rootfs, pulled.env);

    let mounts: Vec<VolumeMount> = spec
        .volumes
        .iter()
        .map(|v| VolumeMount::parse(v))
        .collect::<Result<_>>()?;
    for mount in &mounts {
        vsock_plan::check_shareable(&mount.host, &mount.container)?;
    }
    let run_dir = paths.run_dir(&config.name);
    let root = BlockingDrop::new({
        let (image, run_dir) = (image.clone(), run_dir.clone());
        let mount_points: Vec<String> = mounts.iter().map(|m| m.container.clone()).collect();
        tokio::task::spawn_blocking(move || -> Result<AgentRoot> {
            let root = AgentRoot::prepare(&image, &run_dir)?;
            prepare_guest_root(root.path(), &mount_points)?;
            Ok(root)
        })
        .await??
    });

    // What the sandbox releases after the VMM is gone, in this order.
    let mut held: BlockingDrop<Vec<Box<dyn Send>>> = BlockingDrop::new(Vec::new());
    let sockets = SocketDir::create(&vsock_plan::sockets_dir(&run_dir))?;
    if let Some(broker) = &config.broker {
        let socket = vsock_plan::broker_socket(&run_dir);
        let listener = broker.broker.bind_unix(&socket, attribution).await?;
        held.get_mut()
            .push(Box::new(AbortOnDrop(tokio::spawn(async move {
                if let Err(e) = listener.serve().await {
                    tracing::error!(error = %e, "Egress broker unix listener exited");
                }
            }))));
        held.get_mut().push(Box::new(SocketFile(socket)));
    }

    let volumes: Vec<Volume> = mounts
        .iter()
        .map(|mount| Volume {
            host: mount.host.clone(),
            guest: mount.container.clone(),
            read_only: mount.read_only,
        })
        .collect();
    let plan = vsock_plan::plan(
        &run_dir,
        root.get().path(),
        config.broker.is_some(),
        &volumes,
        ports,
        &spec.entrypoint,
        VIEW,
    );
    let env = agent_env::with_image_env(
        image_env,
        agent_env::agent_env(
            &config.env,
            &spec.env,
            config.broker.as_ref().map(|b| agent_env::BrokerEnv {
                url: microvm::BROKER_GUEST_URL,
                token: b.token.as_deref(),
            }),
        ),
    );
    let launch = microvm::VmLaunch {
        vcpus: vcpus.min(u32::from(u8::MAX)) as u8,
        memory_mb,
        root_path: plan.root.clone(),
        workdir: spec.workdir.clone().unwrap_or_else(|| "/".to_string()),
        exec_path: microvm::GUEST_HELPER_PATH.to_string(),
        args: plan.helper_args.clone(),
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
        writable: plan.writable.clone(),
        shares: plan.shares.clone(),
        sandbox: microvm::sandbox_requested(),
    };

    let vmm = Vmm {
        name: &config.name,
        root: root.get().path(),
        sockets: sockets.path(),
        broker_socket: config
            .broker
            .as_ref()
            .map(|_| vsock_plan::broker_socket(&run_dir)),
        memory_mb,
        vcpus,
        mounts: &mounts,
        plan: &plan,
    };
    let (mut sandbox, cgroup) = vmm.spawn(launch).await?;
    let pid = sandbox.process.pid();
    let forwards: Vec<(u16, Target)> = plan
        .forwards
        .into_iter()
        .map(|(host, socket)| (host, Target::Unix(socket)))
        .collect();
    let published = PortForwarder::start_targets(&forwards).await;
    held.get_mut().push(Box::new(sockets));
    sandbox.resources = held.into_inner();
    state.cgroup_path = cgroup;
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

/// Everything the VMM is started from. macOS only needs the launch itself.
#[cfg_attr(not(krun_sandbox), allow(dead_code))]
struct Vmm<'a> {
    name: &'a str,
    root: &'a Path,
    sockets: &'a Path,
    broker_socket: Option<PathBuf>,
    memory_mb: u32,
    vcpus: u32,
    mounts: &'a [VolumeMount],
    plan: &'a VsockPlan,
}

/// The VMM's cgroup allows this many tasks: its vCPU, virtio and vsock
/// threads.
#[cfg(krun_sandbox)]
const VMM_PIDS_MAX: u64 = 1024;

impl Vmm<'_> {
    /// Start the VMM in qontain-native's sandbox with no network and a
    /// minimal root. Returns the sandbox and its cgroup.
    #[cfg(krun_sandbox)]
    async fn spawn(&self, launch: microvm::VmLaunch) -> Result<(Sandbox, Option<String>)> {
        use qontain_native::{
            NativeContainer, NativeContainerConfig, RootfsMode, SandboxNetwork, SandboxOptions,
            ViewBind, VmmView,
        };
        let config = NativeContainerConfig {
            name: self.name.to_string(),
            root_path: self.root.to_string_lossy().into_owned(),
            entrypoint: String::new(),
            args: vec![],
            env: vec![],
            workdir: "/".to_string(),
            memory_bytes: (u64::from(self.memory_mb) + u64::from(super::VMM_MEMORY_OVERHEAD_MB))
                * 1024
                * 1024,
            cpu_millicores: self.vcpus.saturating_mul(1000),
            pids_max: VMM_PIDS_MAX,
            ports: vec![],
            volumes: vec![],
            allowed_outbound: vec![],
            broker_port: None,
            vmm: Some(launch.into_vmm()?),
        };
        // The VMM creates the published ports' sockets and connects to the
        // broker's, as its own uid.
        let owned: Vec<PathBuf> = std::iter::once(self.sockets.to_path_buf())
            .chain(self.broker_socket.clone())
            .collect();
        let options = SandboxOptions {
            network: SandboxNetwork::None,
            // The agent's root is its own overlay (or copy), never the cache.
            rootfs: RootfsMode::Private,
            vmm_view: VmmView::Minimal {
                root_at: PathBuf::from(vsock_plan::VIEW_ROOT),
                binds: self
                    .plan
                    .binds
                    .iter()
                    .map(|b| ViewBind {
                        host: b.host.clone(),
                        at: b.at.clone(),
                        read_only: b.read_only,
                    })
                    .collect(),
            },
            vmm_owned: owned,
            ..SandboxOptions::default()
        };
        // Forks and waits on pipes, and the sandbox's PR_SET_PDEATHSIG is
        // tied to the forking thread: the spawner thread lives as we do.
        let container = crate::runtime::spawner::on_spawner(move || {
            NativeContainer::start_with(&config, &options)
        })
        .await?
        .context("cannot start the microVM")?;
        let uid = container.workload_host_uid();
        let gid = container
            .id_map()
            .host_id(qontain_native::namespace::DEFAULT_WORKLOAD_ID);
        let cgroup = container.cgroup.path().to_string_lossy().into_owned();
        let sandbox = Sandbox::new(container);
        if let Err(e) = super::native::check_writable_volumes(self.mounts, uid, gid) {
            release(sandbox).await;
            return Err(e);
        }
        Ok((sandbox, Some(cgroup)))
    }

    /// macOS: the VMM as a plain child process in its own process group
    /// (a terminal's Ctrl+C is ours to handle, not the VMM's).
    #[cfg(not(krun_sandbox))]
    async fn spawn(&self, launch: microvm::VmLaunch) -> Result<(Sandbox, Option<String>)> {
        use crate::runtime::sandbox_registry::ChildProcess;
        use std::os::unix::process::CommandExt;
        let mut command = launch.command()?;
        command.process_group(0);
        let child = crate::runtime::spawner::on_spawner(move || command.spawn())
            .await?
            .context("cannot start the microVM")?;
        Ok((Sandbox::new(ChildProcess::new(child)), None))
    }
}

/// Write the guest helper and the volumes' mount points into the agent's
/// own root, never the cache, without following the image's symlinks out
/// of it. The guest cannot create mount points itself: its root is shared
/// by a VMM running as an unprivileged uid that may not write there.
fn prepare_guest_root(root: &Path, mount_points: &[String]) -> Result<()> {
    let rootfs = qontain_oci::Rootfs::open(root)?;
    rootfs
        .write_file_beneath(
            microvm::GUEST_HELPER_PATH,
            &mut std::fs::File::open(microvm::guest_helper()?)?,
            0o755,
        )
        .with_context(|| format!("cannot install the guest helper in {}", root.display()))?;
    for point in mount_points {
        rootfs.create_dir_beneath(point).with_context(|| {
            format!("cannot create the mount point {point} in the agent's root")
        })?;
    }
    Ok(())
}

/// Unlinks the broker socket once its listener is gone.
struct SocketFile(PathBuf);

impl Drop for SocketFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The agent's sockets directory, created empty and private (0700) and
/// removed with the agent. On Linux it is handed to the VMM's uid.
struct SocketDir(PathBuf);

impl SocketDir {
    fn create(path: &Path) -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        // Left by an agent that died: nothing in it is ours to keep.
        if std::fs::symlink_metadata(path).is_ok() {
            std::fs::remove_dir_all(path)
                .with_context(|| format!("cannot remove stale {}", path.display()))?;
        }
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(path)
            .with_context(|| format!("cannot create {}", path.display()))?;
        Ok(Self(path.to_path_buf()))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for SocketDir {
    fn drop(&mut self) {
        // Does not follow symlinks the VMM may have left in it.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sockets_dir_starts_empty_and_private_and_goes_with_the_agent() {
        use std::os::unix::fs::PermissionsExt;
        let run = tempfile::tempdir().unwrap();
        let path = vsock_plan::sockets_dir(run.path());
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("port-1.sock"), "stale").unwrap();
        let dir = SocketDir::create(&path).unwrap();
        assert_eq!(std::fs::read_dir(&path).unwrap().count(), 0);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        drop(dir);
        assert!(!path.exists());
    }
}
