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
//! A VMM either keeps the sandbox's private copy of the host tree (TSI) or
//! is pivoted into a minimal root of its own ([`VmmView::Minimal`], for
//! vsock-only VMs), and a sandbox may have no network at all
//! ([`SandboxNetwork::None`]): no veth or firewall, only an empty network
//! namespace, with its uid range from an [`IdLease`].
//!
//! Children report failures over a pipe; the parent returns once every
//! process has exec'd or one has failed. Child1 dies with the thread that
//! forked it (PR_SET_PDEATHSIG), and the rest of the sandbox with child1.

use crate::cgroup::{self, BlockDevice, Cgroup, CgroupLimits};
use crate::child::{self, Fail, Pipe, Reporter, Stage, check};
use crate::exec::ExecPlan;
use crate::filesystem::{self, BindMount, Layer, MountPlan, RootfsMode};
use crate::landlock::{self, WritePolicy};
use crate::namespace::{self, DEFAULT_WORKLOAD_ID, IdLease, IdMap};
use crate::network::{self, ContainerNetwork, FirewallGuard, NetworkConfig};
use crate::process::{self, Process};
use crate::seccomp::Policy;
use crate::view::{ViewDir, ViewPlan, VmmView};
use anyhow::{Result, anyhow, bail};
use std::ffi::CString;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};

/// Where sandboxes lock their names.
const NAME_LOCK_DIR: &str = "/run/qontain/names";
/// The name lock directory is root's alone.
const NAME_LOCK_DIR_MODE: u32 = 0o700;
/// Where a VMM's process starts.
const VMM_WORKDIR: &std::ffi::CStr = c"/";

/// What a sandbox runs, and with which limits and host access.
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

/// The VMM program a sandbox runs instead of an agent.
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
    /// kernel has it. Only for [`VmmView::HostTree`]: in a minimal view the
    /// writable paths are its read-write binds.
    pub vmm_writable: Vec<PathBuf>,
    /// The sandbox's network.
    pub network: SandboxNetwork,
    /// What of the host a VMM sees.
    pub vmm_view: VmmView,
    /// Host paths handed to the VMM's host uid and gid before it starts
    /// (symlinks are not followed), e.g. the directory it creates its vsock
    /// sockets in. qontain still owns their parent directories.
    pub vmm_owned: Vec<PathBuf>,
    /// Descriptors that become the workload's stdin, stdout and stderr
    /// instead of qontain's own, e.g. the pipes of a server spoken to over
    /// stdio. The caller keeps them open until `start_with` returns and
    /// then closes its copies, so the workload's exit is seen as EOF.
    pub stdio: Option<SandboxStdio>,
}

/// The workload's standard descriptors, see [`SandboxOptions::stdio`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxStdio {
    pub stdin: RawFd,
    pub stdout: RawFd,
    pub stderr: RawFd,
}

impl Default for SandboxOptions {
    fn default() -> Self {
        Self {
            uid: DEFAULT_WORKLOAD_ID,
            gid: DEFAULT_WORKLOAD_ID,
            rootfs: RootfsMode::default(),
            vmm_writable: Vec::new(),
            network: SandboxNetwork::default(),
            vmm_view: VmmView::default(),
            vmm_owned: Vec::new(),
            stdio: None,
        }
    }
}

/// How a sandbox reaches the network.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SandboxNetwork {
    /// A veth to the host with the agent's firewall chains.
    #[default]
    Veth,
    /// None at all: an empty network namespace (loopback only, down), no
    /// veth, no firewall rules. For a vsock-only VMM, which talks to the
    /// host over Unix sockets. Ports, direct destinations and a broker port
    /// are refused.
    None,
}

/// What reserves the sandbox's uid range: its network slot or a lease.
enum IdRange {
    Network(ContainerNetwork),
    Lease(IdLease),
}

/// An exclusive flock on the sandbox's name, held while it lives: a second
/// sandbox of the name would otherwise take the live one's cgroup, layer
/// and staging directory for a dead run's leftovers.
struct NameLock {
    _file: std::fs::File,
}

impl NameLock {
    fn acquire(name: &str) -> Result<Self> {
        Self::acquire_in(Path::new(NAME_LOCK_DIR), name)
    }

    fn acquire_in(dir: &Path, name: &str) -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(NAME_LOCK_DIR_MODE)
            .create(dir)
            .map_err(|e| anyhow!("Failed to create {}: {e}", dir.display()))?;
        let path = dir.join(name);
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|e| anyhow!("Failed to open {}: {e}", path.display()))?;
        // SAFETY: flock on a descriptor `file` owns.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            bail!("a sandbox named {name} is already running");
        }
        Ok(Self { _file: file })
    }
}

/// A running sandbox. Dropping it kills every process in it, removes its
/// cgroup and firewall, and deletes a qontain-managed writable layer.
pub struct NativeContainer {
    pub pid: u32,
    pub name: String,
    // Fields drop in declaration order: the firewall check stops first (it
    // would put back rules the teardown removes), then the processes go,
    // then the cgroup (which kills stragglers and waits for it to empty),
    // and only then the network slot (and with it the uid range) and the
    // layer.
    _firewall: Option<FirewallGuard>,
    process: Process,
    pub cgroup: Cgroup,
    _ids: IdRange,
    layer: Option<Layer>,
    _view_dir: Option<ViewDir>,
    _name: NameLock,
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
        let volumes = validate(config, options)?;
        let image_root = Path::new(&config.root_path);
        let view = view_plan(config, options)?;
        let payload = Payload::new(config, options, &volumes, view.as_ref())?;
        let hostname = CString::new(config.name.as_str())?;

        // Host state, each part undone by its Drop if a later step fails.
        // The name lock goes first: only while it is held are a leftover
        // layer, cgroup and staging directory of that name treated as stale.
        let name_lock = NameLock::acquire(&config.name)?;
        let ids = match options.network {
            SandboxNetwork::Veth => {
                IdRange::Network(ContainerNetwork::setup_host_side(&NetworkConfig {
                    container_name: config.name.clone(),
                    allowed_outbound: config.allowed_outbound.clone(),
                    broker_port: config.broker_port,
                })?)
            }
            SandboxNetwork::None => IdRange::Lease(IdLease::acquire()?),
        };
        let layer = Layer::prepare(&config.name, &options.rootfs)?;
        let id_map = match &ids {
            IdRange::Network(network) => IdMap::for_slot(network.slot()),
            IdRange::Lease(lease) => lease.id_map(),
        };
        let workload_uid = id_map
            .host_id(options.uid)
            .expect("validate checked the uid is in the map");
        let workload_gid = id_map
            .host_id(options.gid)
            .expect("validate checked the gid is in the map");
        for path in &options.vmm_owned {
            std::os::unix::fs::lchown(path, Some(workload_uid), Some(workload_gid))
                .map_err(|e| anyhow!("cannot hand {} to the VMM: {e}", path.display()))?;
        }
        let cgroup = Cgroup::create(
            &config.name,
            &cgroup_limits(config, image_root, layer.as_ref(), &volumes),
        )?;
        let view_dir = view
            .as_ref()
            .map(|_| ViewDir::create(&config.name))
            .transpose()?;
        let shadowed = shadowed_paths(view_dir.as_ref().map(ViewDir::path), image_root, config);
        let mounts = MountPlan::new(
            image_root,
            layer.as_ref(),
            options.rootfs == RootfsMode::Private,
            &volumes,
            config.vmm.is_none(),
            &shadowed,
        )?;
        let plan = ChildPlan {
            // SAFETY: getpid takes no arguments and cannot fail.
            parent: unsafe { libc::getpid() },
            hostname,
            mounts,
            view,
            payload,
            uid: options.uid,
            gid: options.gid,
            stdio: options.stdio,
        };

        let (process, report) = spawn(&plan, |pid| {
            id_map.write(pid)?;
            cgroup.add_process(pid as u32)?;
            if let IdRange::Network(network) = &ids {
                network.attach(pid as u32)?;
            }
            Ok(())
        })?;
        for Fail(stage, errno) in
            child::collect_reports(&report, child::SETUP_TIMEOUT)?.into_result()?
        {
            let error = std::io::Error::from_raw_os_error(errno);
            if stage == Stage::MountOverlay {
                tracing::warn!(name = %config.name, %error, "overlayfs mount failed; the sandbox root is read-only");
            } else {
                tracing::warn!(name = %config.name, %error, "sandbox setup: {}", stage.describe());
            }
        }

        let container_ip = match &ids {
            IdRange::Network(network) => network.container_ip(),
            IdRange::Lease(_) => String::new(),
        };
        // An agent whose isolation cannot be kept is stopped, not left open.
        let firewall = match &ids {
            IdRange::Network(network) => {
                let cgroup_path = cgroup.path().to_path_buf();
                let name = config.name.clone();
                Some(network.guard(move || {
                    tracing::error!(name = %name, "Stopping the sandbox: its firewall is gone");
                    cgroup::kill_all_in(&cgroup_path);
                })?)
            }
            IdRange::Lease(_) => None,
        };
        let pid = process.pid() as u32;
        tracing::info!(name = %config.name, pid, ip = %container_ip, host_uid = workload_uid, "Native container started");
        Ok(Self {
            _firewall: firewall,
            pid,
            name: config.name.clone(),
            process,
            cgroup,
            _ids: ids,
            layer,
            _view_dir: view_dir,
            _name: name_lock,
            container_ip,
            id_map,
            workload_uid,
        })
    }

    /// The unique IP address assigned to this container (e.g. "10.200.3.2"),
    /// or "" for a sandbox without a network.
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

/// Everything about a start that can be refused before the host changes,
/// and the volumes as bind mounts.
fn validate(config: &NativeContainerConfig, options: &SandboxOptions) -> Result<Vec<BindMount>> {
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
    let wants_network = !config.ports.is_empty()
        || !config.allowed_outbound.is_empty()
        || config.broker_port.is_some();
    if options.network == SandboxNetwork::None && wants_network {
        bail!("a sandbox without a network cannot publish ports, reach hosts or a broker");
    }
    Ok(volumes)
}

/// The host paths the payload must reach by their host path from beneath
/// directories it cannot search. A VMM keeping the host tree runs as the
/// workload uid: its program must be reachable from there, like the root.
/// A minimal view binds both in by their host paths; only init's pivot into
/// the view's staging directory, beneath root-only /run/qontain/views,
/// needs one.
fn shadowed_paths(
    view_dir: Option<&Path>,
    image_root: &Path,
    config: &NativeContainerConfig,
) -> Vec<PathBuf> {
    if let Some(dir) = view_dir {
        return vec![dir.to_path_buf()];
    }
    std::iter::once(image_root.to_path_buf())
        .chain(
            config
                .vmm
                .iter()
                .map(|vmm| PathBuf::from(&vmm.program))
                .filter(|program| program.is_absolute()),
        )
        .collect()
}

/// Fork child1, wait until it is ready, run `host_side` (maps, cgroup,
/// veth) and let it go. Returns the process, which kills and reaps child1
/// if anything after the fork fails, and the report pipe to collect.
fn spawn(
    plan: &ChildPlan,
    host_side: impl FnOnce(libc::pid_t) -> Result<()>,
) -> Result<(Process, OwnedFd)> {
    let ready = Pipe::new()?;
    let go = Pipe::new()?;
    let report = Pipe::new()?;
    // SAFETY: the child only runs child1, which makes async-signal-safe
    // calls on data prepared before the fork, and never returns.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // SAFETY: closes this process's copies of the parent's ends.
        unsafe {
            libc::close(ready.read.as_raw_fd());
            libc::close(go.write.as_raw_fd());
            libc::close(report.read.as_raw_fd());
        }
        child1(
            plan,
            ready.write.as_raw_fd(),
            go.read.as_raw_fd(),
            Reporter::new(&report.write),
        );
    }
    if pid < 0 {
        bail!("fork failed: {}", std::io::Error::last_os_error());
    }
    let process = Process::new(pid);
    drop(ready.write);
    drop(go.read);
    drop(report.write);

    if !child::wait_for_byte(&ready.read, child::SETUP_TIMEOUT)? {
        return Err(reported_failure(&report.read));
    }
    host_side(pid)?;
    if child::write_byte(go.write.as_raw_fd()).is_err() {
        return Err(reported_failure(&report.read));
    }
    Ok((process, report.read))
}

/// The error a child reported before exiting, or a generic one.
fn reported_failure(report: &OwnedFd) -> anyhow::Error {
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

/// The minimal root of a VMM that asks for one.
fn view_plan(config: &NativeContainerConfig, options: &SandboxOptions) -> Result<Option<ViewPlan>> {
    let VmmView::Minimal { root_at, binds } = &options.vmm_view else {
        return Ok(None);
    };
    let Some(vmm) = &config.vmm else {
        bail!("a minimal root is only for a VMM");
    };
    if !options.vmm_writable.is_empty() {
        bail!("in a minimal VMM root, the writable paths are its read-write binds");
    }
    let program = Path::new(&vmm.program);
    if !program.is_absolute() {
        bail!("the VMM program must be an absolute path: {}", vmm.program);
    }
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    ViewPlan::new(
        &ViewDir::path_for(&config.name),
        Path::new(&config.root_path),
        options.rootfs == RootfsMode::ReadOnly,
        root_at,
        binds,
        program,
        &maps,
    )
    .map(Some)
}

impl Payload {
    fn new(
        config: &NativeContainerConfig,
        options: &SandboxOptions,
        volumes: &[BindMount],
        view: Option<&ViewPlan>,
    ) -> Result<Self> {
        let Some(vmm) = &config.vmm else {
            return Ok(Payload::Agent {
                exec: ExecPlan::new(&config.entrypoint, &config.args, &config.env)?,
                workdir: CString::new(config.workdir.as_str())
                    .map_err(|_| anyhow!("workdir contains a NUL byte: {:?}", config.workdir))?,
                seccomp: Policy::container()?,
            });
        };
        if let Some(view) = view {
            let landlock = WritePolicy::for_view(view.writable())?;
            if landlock.is_none() {
                tracing::warn!(
                    name = %config.name,
                    "Landlock (ABI 2+, Linux 5.19+) is unavailable; the VMM's writes are confined by its uid and read-only mounts"
                );
            }
            let program = view.program().to_string_lossy();
            return Ok(Payload::Vmm {
                exec: ExecPlan::new(&program, &vmm.args, &vmm.env)?,
                landlock,
            });
        }
        let landlock = WritePolicy::new(&vmm_writable_paths(config, options, volumes))?;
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

/// What a VMM keeping the host tree may write: its guest root, its writable
/// volumes, its devices and the caller's extra paths. Writable volumes are
/// mounted beneath the root, so the root's rule covers them; listing their
/// host paths keeps that true if the VMM ever reaches them by their host
/// path.
fn vmm_writable_paths(
    config: &NativeContainerConfig,
    options: &SandboxOptions,
    volumes: &[BindMount],
) -> Vec<PathBuf> {
    std::iter::once(PathBuf::from(&config.root_path))
        .chain(
            volumes
                .iter()
                .filter(|v| !v.read_only)
                .map(|v| PathBuf::from(&v.host_path)),
        )
        .chain(landlock::vmm_device_paths().iter().map(|p| p.to_path_buf()))
        .chain(options.vmm_writable.iter().cloned())
        .collect()
}

/// Everything the children need, prepared before fork.
struct ChildPlan {
    parent: libc::pid_t,
    hostname: CString,
    mounts: MountPlan,
    /// A VMM's minimal root, built after `mounts`.
    view: Option<ViewPlan>,
    payload: Payload,
    uid: u32,
    gid: u32,
    stdio: Option<SandboxStdio>,
}

/// Exit at once if the parent that forked this process is gone: the
/// parent-death signal armed just before would never come.
fn exit_unless_parent_is(parent: libc::pid_t) {
    // SAFETY: both calls take integers only.
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
        if libc::getppid() != parent {
            child::exit_now(child::EXIT_SETUP_FAILED);
        }
    }
}

/// Child1: runs after the first fork and never returns.
fn child1(plan: &ChildPlan, ready: RawFd, go: RawFd, reporter: Reporter) -> ! {
    let r = &reporter;
    exit_unless_parent_is(plan.parent);
    if let Some(stdio) = plan.stdio {
        connect_stdio(stdio).unwrap_or_else(|f| r.fail(f));
    }
    child::close_fds_except([ready, go, reporter.fd()]);
    // SAFETY: unshare takes flags only.
    check(
        unsafe { libc::unshare(libc::CLONE_NEWNS) },
        Stage::UnshareMountNamespace,
    )
    .unwrap_or_else(|f| r.fail(f));
    filesystem::make_mounts_private().unwrap_or_else(|f| r.fail(f));
    plan.mounts.mount_host_side(r).unwrap_or_else(|f| r.fail(f));
    if let Some(view) = &plan.view {
        view.mount_host_side().unwrap_or_else(|f| r.fail(f));
    }
    // SAFETY: unshare takes flags; the hostname is a buffer of the length
    // passed.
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
    child::write_byte(ready).unwrap_or_else(|e| r.fail(Fail(Stage::SignalReady, e)));
    // The parent closes the pipe instead of writing if it gives up.
    child::read_byte(go).unwrap_or_else(|e| r.fail(Fail(Stage::WaitForParent, e)));
    namespace::become_namespace_root().unwrap_or_else(|f| r.fail(f));
    // Changing uid cleared the parent-death signal: re-arm it.
    exit_unless_parent_is(plan.parent);
    // SAFETY: closes the two handshake pipes, which nothing uses any more;
    // unshare takes flags only.
    unsafe {
        libc::close(ready);
        libc::close(go);
        // We are now in the agent's cgroup, which becomes the namespace root.
        check(libc::unshare(libc::CLONE_NEWCGROUP), Stage::UnshareCgroup)
            .unwrap_or_else(|f| r.fail(f));
    }
    // Init cannot see child1's pid from inside the PID namespace, so it
    // checks this pipe instead: child1 holds the write end until it dies.
    let mut lifeline = [0; 2];
    // SAFETY: `lifeline` has room for both descriptors.
    check(
        unsafe { libc::pipe2(lifeline.as_mut_ptr(), libc::O_CLOEXEC) },
        Stage::Fork,
    )
    .unwrap_or_else(|f| r.fail(f));
    process::supervise(reporter, || init(plan, reporter, lifeline))
}

/// Make `stdio` this process's standard descriptors, which init and the
/// workload inherit. Before `close_fds_except`, which closes the originals.
/// Async-signal-safe.
fn connect_stdio(stdio: SandboxStdio) -> Result<(), Fail> {
    for (fd, target) in [
        (stdio.stdin, libc::STDIN_FILENO),
        (stdio.stdout, libc::STDOUT_FILENO),
        (stdio.stderr, libc::STDERR_FILENO),
    ] {
        // SAFETY: dup2 takes integers; replacing this process's standard
        // descriptors is what the caller asked for.
        check(unsafe { libc::dup2(fd, target) }, Stage::Stdio)?;
    }
    Ok(())
}

/// PID 1 of the sandbox.
fn init(plan: &ChildPlan, reporter: Reporter, [lifeline, child1_end]: [RawFd; 2]) -> ! {
    // SAFETY: closes init's copy of child1's end; the rest take integers or
    // a valid pollfd.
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
            child::exit_now(child::EXIT_SETUP_FAILED);
        }
    }
    if let Some(view) = &plan.view {
        view.enter().unwrap_or_else(|f| reporter.fail(f));
    } else if matches!(plan.payload, Payload::Agent { .. }) {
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
    // SAFETY: setsid takes no arguments.
    check(unsafe { libc::setsid() }, Stage::Setsid).unwrap_or_else(|f| r.fail(f));
    namespace::become_workload_user(plan.uid, plan.gid).unwrap_or_else(|f| r.fail(f));
    match &plan.payload {
        Payload::Agent {
            exec,
            workdir,
            seccomp,
        } => {
            chdir(workdir).unwrap_or_else(|f| r.fail(f));
            seccomp
                .apply_after_fork()
                .unwrap_or_else(|e| r.fail(Fail(Stage::Seccomp, e)));
            r.fail(exec.exec())
        }
        Payload::Vmm { exec, landlock } => {
            chdir(VMM_WORKDIR).unwrap_or_else(|f| r.fail(f));
            if let Some(policy) = landlock {
                policy.apply_after_fork().unwrap_or_else(|f| r.fail(f));
            }
            r.fail(exec.exec())
        }
    }
}

fn chdir(dir: &std::ffi::CStr) -> Result<(), Fail> {
    // SAFETY: `dir` is NUL-terminated.
    check(unsafe { libc::chdir(dir.as_ptr()) }, Stage::Chdir).map(|_| ())
}

#[cfg(test)]
mod tests;
