//! Starting a sandbox.
//!
//! ```text
//! parent (qontain, host root)
//!   prepares everything the children need, sets up the veth, firewall,
//!   writable layer and cgroup, then forks:
//! child1 (host root, then a new user namespace)
//!   1. private mount namespace: mounts the root, /dev, /tmp, volumes
//!   2. unshares user/mount/PID/net/UTS/IPC namespaces, sets the hostname
//!   3. tells the parent; the parent writes the uid/gid maps, moves child1
//!      into the cgroup and the veth into its netns, and says go
//!   4. unshares the cgroup namespace, forks init, and supervises it
//! init (PID 1 in the sandbox)
//!   mounts /proc, pivots into the root (not for a VMM), forks the payload,
//!   forwards stop signals to it, reaps orphans, exits with its status
//! payload
//!   new session, no groups or capabilities, workload uid, then either
//!   the agent (seccomp) or the VMM (Landlock), via execve
//! ```
//!
//! Children report failures over a pipe; the parent returns once every
//! process has exec'd or one has failed. Child1 dies with the thread that
//! forked it (PR_SET_PDEATHSIG), and the rest of the sandbox with child1.

use crate::cgroup::{self, BlockDevice, Cgroup, CgroupLimits};
use crate::child::{self, Pipe, Reporter, Stage, check};
use crate::exec::ExecPlan;
use crate::filesystem::{self, BindMount, Layer, MountPlan, RootfsMode};
use crate::landlock::{self, WritePolicy};
use crate::namespace::{self, DEFAULT_WORKLOAD_ID, IdMap};
use crate::network::{self, ContainerNetwork, NetworkConfig};
use crate::process::{self, Process};
use crate::seccomp::Policy;
use anyhow::{Result, anyhow, bail};
use std::ffi::CString;
use std::os::fd::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct NativeContainerConfig {
    pub name: String,
    pub root_path: String,
    pub entrypoint: String,
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub workdir: String,
    pub memory_bytes: u64,
    pub cpu_millicores: u32,
    pub pids_max: u64,
    pub ports: Vec<(u16, u16)>,
    pub volumes: Vec<(String, String, bool)>,
    /// IPv4 addresses or CIDRs the agent may reach directly.
    pub allowed_outbound: Vec<String>,
    /// Host-side egress broker port. When set, container traffic to
    /// BROKER_VIRTUAL_IP is DNAT'd to the host gateway at this port.
    pub broker_port: Option<u16>,
    /// When set, the sandbox runs this host-side VMM instead of pivoting
    /// into `root_path`. The VMM keeps the sandbox's namespaces, cgroup and
    /// uid, boots the workload in a KVM guest whose root is `root_path`, and
    /// applies its own seccomp policy once configured.
    pub vmm: Option<VmmLaunch>,
}

#[derive(Debug, Clone)]
pub struct VmmLaunch {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<String>,
}

/// Sandbox settings beyond [`NativeContainerConfig`]; the defaults are the
/// secure choice.
#[derive(Debug, Clone)]
pub struct SandboxOptions {
    /// Container uid the workload (or VMM) runs as. Container ids map to a
    /// per-sandbox host range, see [`IdMap`].
    pub uid: u32,
    /// Container gid the workload (or VMM) runs as.
    pub gid: u32,
    /// How the root is made writable.
    pub rootfs: RootfsMode,
    /// Host paths the VMM may write besides its root and volumes, e.g. the
    /// directory of its vsock sockets. Enforced with Landlock where the
    /// kernel has it.
    pub vmm_writable: Vec<PathBuf>,
}

impl Default for SandboxOptions {
    fn default() -> Self {
        Self {
            uid: DEFAULT_WORKLOAD_ID,
            gid: DEFAULT_WORKLOAD_ID,
            rootfs: RootfsMode::default(),
            vmm_writable: Vec::new(),
        }
    }
}

/// A running sandbox. Dropping it kills every process in it, removes its
/// cgroup and firewall, and deletes a qontain-managed writable layer.
pub struct NativeContainer {
    pub pid: u32,
    pub name: String,
    // Fields drop in declaration order: the processes go first, then the
    // cgroup (which kills stragglers and waits for it to empty), and only
    // then the network slot (and with it the uid range) and the layer.
    process: Process,
    pub cgroup: Cgroup,
    _network: ContainerNetwork,
    layer: Option<Layer>,
    container_ip: String,
    id_map: IdMap,
    workload_uid: u32,
}

impl NativeContainer {
    /// Start with the default [`SandboxOptions`].
    pub fn start(config: &NativeContainerConfig) -> Result<Self> {
        Self::start_with(config, &SandboxOptions::default())
    }

    /// Start a sandbox. Call from a thread that lives as long as the
    /// sandbox should (e.g. a tokio worker, not `spawn_blocking`): the
    /// kernel's parent-death signal follows the forking thread, so the
    /// sandbox is killed when that thread exits.
    pub fn start_with(config: &NativeContainerConfig, options: &SandboxOptions) -> Result<Self> {
        tracing::info!(name = %config.name, "Starting native container");
        crate::validate_name(&config.name)?;
        let volumes: Vec<BindMount> = config
            .volumes
            .iter()
            .map(|(host, container, read_only)| BindMount {
                host_path: host.clone(),
                container_path: container.clone(),
                read_only: *read_only,
            })
            .collect();
        for volume in &volumes {
            filesystem::container_path_components(&volume.container_path)?;
        }
        network::parse_direct_destinations(&config.allowed_outbound)?;
        if options.uid >= namespace::ID_MAP_SIZE || options.gid >= namespace::ID_MAP_SIZE {
            bail!("workload uid/gid must be below {}", namespace::ID_MAP_SIZE);
        }
        let image_root = Path::new(&config.root_path);
        let payload = Payload::new(config, options, &volumes)?;
        let hostname = CString::new(config.name.as_str())?;

        // Host state, each part undone by its Drop if a later step fails.
        // The network goes first: its veth is named after the sandbox, so
        // creating it fails while a sandbox of this name is alive, and only
        // then are a leftover layer and cgroup of that name treated as stale.
        let network = ContainerNetwork::setup_host_side(&NetworkConfig {
            container_name: config.name.clone(),
            allowed_outbound: config.allowed_outbound.clone(),
            broker_port: config.broker_port,
        })?;
        let layer = Layer::prepare(&config.name, &options.rootfs)?;
        let id_map = IdMap::for_slot(network.slot());
        let workload_uid = id_map.host_id(options.uid).expect("uid checked above");
        let cgroup = Cgroup::create(
            &config.name,
            &cgroup_limits(config, image_root, layer.as_ref(), &volumes),
        )?;
        // A VMM keeps the host tree and runs as the workload uid: its
        // program must be reachable from there, like the root.
        let reachable: Vec<PathBuf> = config
            .vmm
            .iter()
            .map(|vmm| PathBuf::from(&vmm.program))
            .filter(|program| program.is_absolute())
            .collect();
        let mounts = MountPlan::new(
            image_root,
            layer.as_ref(),
            &volumes,
            config.vmm.is_none(),
            &reachable,
        )?;
        let plan = ChildPlan {
            parent: unsafe { libc::getpid() },
            hostname,
            mounts,
            payload,
            uid: options.uid,
            gid: options.gid,
        };

        let ready = Pipe::new()?;
        let go = Pipe::new()?;
        let report = Pipe::new()?;
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            unsafe {
                libc::close(ready.read.as_raw_fd());
                libc::close(go.write.as_raw_fd());
                libc::close(report.read.as_raw_fd());
            }
            child1(
                &plan,
                ready.write.as_raw_fd(),
                go.read.as_raw_fd(),
                Reporter::new(&report.write),
            );
        }
        if pid < 0 {
            bail!("fork failed: {}", std::io::Error::last_os_error());
        }
        // Kills and reaps child1 if anything below fails.
        let process = Process::new(pid);
        drop(ready.write);
        drop(go.read);
        drop(report.write);

        if !child::wait_for_byte(&ready.read, child::SETUP_TIMEOUT)? {
            return Err(reported_failure(&report.read));
        }
        id_map.write(pid)?;
        cgroup.add_process(pid as u32)?;
        network.attach(pid as u32)?;
        if child::write_byte(go.write.as_raw_fd()).is_err() {
            return Err(reported_failure(&report.read));
        }
        drop(go.write);
        for child::Fail(stage, errno) in
            child::collect_reports(&report.read, child::SETUP_TIMEOUT)?.into_result()?
        {
            let error = std::io::Error::from_raw_os_error(errno);
            if stage == Stage::MountOverlay {
                tracing::warn!(name = %config.name, %error, "overlayfs mount failed; the sandbox root is read-only");
            } else {
                tracing::warn!(name = %config.name, %error, "sandbox setup: {}", stage.describe());
            }
        }

        let container_ip = network.container_ip();
        tracing::info!(name = %config.name, pid, ip = %container_ip, host_uid = workload_uid, "Native container started");
        Ok(Self {
            pid: pid as u32,
            name: config.name.clone(),
            process,
            cgroup,
            _network: network,
            layer,
            container_ip,
            id_map,
            workload_uid,
        })
    }

    /// The unique IP address assigned to this container (e.g. "10.200.3.2").
    pub fn container_ip(&self) -> &str {
        &self.container_ip
    }

    /// The sandbox's uid/gid mapping.
    pub fn id_map(&self) -> IdMap {
        self.id_map
    }

    /// The host uid the workload runs as: give it access to a writable
    /// volume by making the volume writable for this uid.
    pub fn workload_host_uid(&self) -> u32 {
        self.workload_uid
    }

    /// The writable layer directory, if the root has one.
    pub fn layer_dir(&self) -> Option<&Path> {
        self.layer.as_ref().map(Layer::dir)
    }

    /// Wait for the container to exit and return its exit code.
    pub fn wait(&mut self) -> Result<i32> {
        self.process.wait()
    }

    /// Reap the sandbox if it has exited, without blocking. Returns its exit
    /// code once it is gone.
    pub fn try_wait(&mut self) -> Result<Option<i32>> {
        self.process.try_wait()
    }

    /// Send SIGKILL to the sandbox.
    pub fn kill(&self) -> Result<()> {
        self.process.signal(libc::SIGKILL)
    }

    /// Send SIGTERM to request a graceful shutdown; the sandbox's init
    /// forwards it to the workload.
    pub fn signal_stop(&self) -> Result<()> {
        self.process.signal(libc::SIGTERM)
    }
}

/// The error a child reported before exiting, or a generic one.
fn reported_failure(report: &std::os::fd::OwnedFd) -> anyhow::Error {
    match child::collect_reports(report, child::SETUP_TIMEOUT) {
        Ok(reports) => match reports.fatal {
            Some(fail) => child::describe(fail),
            None => anyhow!("the sandbox exited during setup"),
        },
        Err(e) => e,
    }
}

fn cgroup_limits(
    config: &NativeContainerConfig,
    image_root: &Path,
    layer: Option<&Layer>,
    volumes: &[BindMount],
) -> CgroupLimits {
    let mut io_devices: Vec<BlockDevice> = Vec::new();
    let paths = std::iter::once(image_root)
        .chain(layer.map(Layer::dir))
        .chain(volumes.iter().map(|v| Path::new(&v.host_path)));
    for device in paths.filter_map(BlockDevice::backing) {
        if !io_devices.contains(&device) {
            io_devices.push(device);
        }
    }
    CgroupLimits {
        memory_bytes: config.memory_bytes,
        cpu_quota_us: cgroup::cpu_quota_us(config.cpu_millicores, cgroup::CPU_PERIOD_US),
        cpu_period_us: cgroup::CPU_PERIOD_US,
        pids_max: config.pids_max,
        io_max_read_bps: Some(cgroup::DEFAULT_IO_READ_BPS),
        io_max_write_bps: Some(cgroup::DEFAULT_IO_WRITE_BPS),
        io_devices,
    }
}

/// What the sandbox finally runs.
enum Payload {
    Agent {
        exec: ExecPlan,
        workdir: CString,
        seccomp: Policy,
    },
    Vmm {
        exec: ExecPlan,
        landlock: Option<WritePolicy>,
    },
}

impl Payload {
    fn new(
        config: &NativeContainerConfig,
        options: &SandboxOptions,
        volumes: &[BindMount],
    ) -> Result<Self> {
        let Some(vmm) = &config.vmm else {
            return Ok(Payload::Agent {
                exec: ExecPlan::new(&config.entrypoint, &config.args, &config.env)?,
                workdir: CString::new(config.workdir.as_str())
                    .map_err(|_| anyhow!("workdir contains a NUL byte: {:?}", config.workdir))?,
                seccomp: Policy::container()?,
            });
        };
        // Writable volumes are mounted beneath the root, so the root's rule
        // covers them; listing their host paths keeps that true if the VMM
        // ever reaches them by their host path.
        let writable: Vec<PathBuf> = std::iter::once(PathBuf::from(&config.root_path))
            .chain(
                volumes
                    .iter()
                    .filter(|v| !v.read_only)
                    .map(|v| PathBuf::from(&v.host_path)),
            )
            .chain(landlock::vmm_device_paths().iter().map(|p| p.to_path_buf()))
            .chain(options.vmm_writable.iter().cloned())
            .collect();
        let landlock = WritePolicy::new(&writable)?;
        if landlock.is_none() {
            tracing::warn!(
                name = %config.name,
                "Landlock (ABI 2+, Linux 5.19+) is unavailable; the VMM's writes are confined only by its uid"
            );
        }
        Ok(Payload::Vmm {
            exec: ExecPlan::new(&vmm.program, &vmm.args, &vmm.env)?,
            landlock,
        })
    }
}

/// Everything the children need, prepared before fork.
struct ChildPlan {
    parent: libc::pid_t,
    hostname: CString,
    mounts: MountPlan,
    payload: Payload,
    uid: u32,
    gid: u32,
}

/// Child1: runs after the first fork and never returns.
fn child1(plan: &ChildPlan, ready: RawFd, go: RawFd, reporter: Reporter) -> ! {
    let r = &reporter;
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
        if libc::getppid() != plan.parent {
            libc::_exit(child::EXIT_SETUP_FAILED);
        }
    }
    child::close_fds_except([ready, go, reporter.fd()]);
    unsafe {
        check(
            libc::unshare(libc::CLONE_NEWNS),
            Stage::UnshareMountNamespace,
        )
        .unwrap_or_else(|f| r.fail(f));
    }
    filesystem::make_mounts_private().unwrap_or_else(|f| r.fail(f));
    plan.mounts.mount_host_side(r).unwrap_or_else(|f| r.fail(f));
    unsafe {
        check(
            libc::unshare(namespace::NAMESPACE_FLAGS),
            Stage::UnshareNamespaces,
        )
        .unwrap_or_else(|f| r.fail(f));
        check(
            libc::sethostname(plan.hostname.as_ptr(), plan.hostname.as_bytes().len()),
            Stage::SetHostname,
        )
        .unwrap_or_else(|f| r.fail(f));
    }
    child::write_byte(ready).unwrap_or_else(|e| r.fail(child::Fail(Stage::SignalReady, e)));
    // The parent closes the pipe instead of writing if it gives up.
    child::read_byte(go).unwrap_or_else(|e| r.fail(child::Fail(Stage::WaitForParent, e)));
    namespace::become_namespace_root().unwrap_or_else(|f| r.fail(f));
    unsafe {
        // Changing uid cleared the parent-death signal: re-arm it, then make
        // sure the parent did not die before that.
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
        if libc::getppid() != plan.parent {
            libc::_exit(child::EXIT_SETUP_FAILED);
        }
        libc::close(ready);
        libc::close(go);
        // We are now in the agent's cgroup, which becomes the namespace root.
        check(libc::unshare(libc::CLONE_NEWCGROUP), Stage::UnshareCgroup)
            .unwrap_or_else(|f| r.fail(f));
    }
    // Init cannot see child1's pid from inside the PID namespace, so it
    // checks this pipe instead: child1 holds the write end until it dies.
    let mut lifeline = [0; 2];
    unsafe {
        check(
            libc::pipe2(lifeline.as_mut_ptr(), libc::O_CLOEXEC),
            Stage::Fork,
        )
    }
    .unwrap_or_else(|f| r.fail(f));
    process::supervise(reporter, || init(plan, reporter, lifeline))
}

/// PID 1 of the sandbox.
fn init(plan: &ChildPlan, reporter: Reporter, [lifeline, child1_end]: [RawFd; 2]) -> ! {
    unsafe {
        libc::close(child1_end);
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
        // child1 died before the death signal was armed: nobody would
        // ever stop this sandbox.
        let mut poll = libc::pollfd {
            fd: lifeline,
            events: libc::POLLIN,
            revents: 0,
        };
        if libc::poll(&mut poll, 1, 0) != 0 {
            libc::_exit(child::EXIT_SETUP_FAILED);
        }
    }
    if matches!(plan.payload, Payload::Agent { .. }) {
        plan.mounts
            .enter_root()
            .unwrap_or_else(|f| reporter.fail(f));
    }
    process::supervise(reporter, || run_payload(plan, reporter))
}

fn run_payload(plan: &ChildPlan, reporter: Reporter) -> ! {
    let r = &reporter;
    process::reset_signals_for_exec();
    // A new session has no controlling terminal, so TIOCSTI cannot inject
    // keystrokes into the terminal qontain was started from.
    unsafe { check(libc::setsid(), Stage::Setsid) }.unwrap_or_else(|f| r.fail(f));
    namespace::become_workload_user(plan.uid, plan.gid).unwrap_or_else(|f| r.fail(f));
    match &plan.payload {
        Payload::Agent {
            exec,
            workdir,
            seccomp,
        } => {
            unsafe { check(libc::chdir(workdir.as_ptr()), Stage::Chdir) }
                .unwrap_or_else(|f| r.fail(f));
            seccomp
                .apply_after_fork()
                .unwrap_or_else(|e| r.fail(child::Fail(Stage::Seccomp, e)));
            r.fail(exec.exec())
        }
        Payload::Vmm { exec, landlock } => {
            unsafe { check(libc::chdir(c"/".as_ptr()), Stage::Chdir) }
                .unwrap_or_else(|f| r.fail(f));
            if let Some(policy) = landlock {
                policy.apply_after_fork().unwrap_or_else(|f| r.fail(f));
            }
            r.fail(exec.exec())
        }
    }
}
