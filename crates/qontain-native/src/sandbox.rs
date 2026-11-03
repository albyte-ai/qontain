use crate::cgroup::{Cgroup, CgroupLimits};
use crate::filesystem::{BindMount, RootfsConfig, bind_volumes, make_mounts_private, setup_rootfs};
use crate::namespace::{self, NamespaceConfig};
use crate::network::{ContainerNetwork, NetworkConfig, PortForward};
use anyhow::Result;
use nix::sys::wait::waitpid;
use nix::unistd::{ForkResult, Pid, fork};
use std::ffi::CString;
use std::io::{Read, Write};
use std::os::unix::io::FromRawFd;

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
    pub allowed_outbound: Vec<String>,
    /// Host-side egress broker port. When set, container traffic to
    /// BROKER_VIRTUAL_IP is DNAT'd to the host gateway at this port.
    pub broker_port: Option<u16>,
    /// When set, the sandbox runs this host-side VMM instead of pivoting
    /// into `root_path`. The VMM keeps the sandbox's network namespace,
    /// cgroup and uid, and boots the workload in a KVM guest. Seccomp is not
    /// applied to it because the container filter does not allow KVM ioctls.
    pub vmm: Option<VmmLaunch>,
}

#[derive(Debug, Clone)]
pub struct VmmLaunch {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<String>,
}

pub struct NativeContainer {
    pub pid: u32,
    pub name: String,
    pub cgroup: Cgroup,
    /// Set once the init process has been reaped, so Drop never signals a
    /// pid that may since have been reused.
    reaped: bool,
    /// Held for its `Drop` implementation which cleans up iptables rules and
    /// the veth pair.  Also exposes the container IP via `container_ip()`.
    network: ContainerNetwork,
}

impl NativeContainer {
    /// Return the unique IP address assigned to this container
    /// (e.g. "10.200.3.2").
    pub fn container_ip(&self) -> &str {
        self.network.container_ip()
    }
}

/// Synchronisation pipe: parent writes one byte when child may proceed.
struct SyncPipe {
    read_fd: i32,
    write_fd: i32,
}

impl SyncPipe {
    fn new() -> Result<Self> {
        let mut fds = [0i32; 2];
        let ret = unsafe { libc::pipe(fds.as_mut_ptr()) };
        if ret != 0 {
            anyhow::bail!("pipe() failed: {}", std::io::Error::last_os_error());
        }
        Ok(Self {
            read_fd: fds[0],
            write_fd: fds[1],
        })
    }

    /// Signal the child to proceed.  Closes the write end afterwards.
    fn signal(&self) -> Result<()> {
        let mut f = unsafe { std::fs::File::from_raw_fd(self.write_fd) };
        f.write_all(&[1])?;
        // File::drop closes the fd
        Ok(())
    }

    /// Block until the parent signals.  Closes the read end afterwards.
    fn wait(&self) -> Result<()> {
        let mut f = unsafe { std::fs::File::from_raw_fd(self.read_fd) };
        let mut buf = [0u8; 1];
        f.read_exact(&mut buf)?;
        Ok(())
    }

    /// Close the write end (in the child process which doesn't need it).
    fn close_write(&self) {
        unsafe {
            libc::close(self.write_fd);
        }
    }

    /// Close the read end (in the parent process which doesn't need it).
    fn close_read(&self) {
        unsafe {
            libc::close(self.read_fd);
        }
    }
}

impl NativeContainer {
    /// Start a container using the correct Linux container creation sequence:
    ///
    /// ```text
    /// Parent:
    ///   1. Create cgroup (limits written, no processes yet)
    ///   2. Create synchronisation pipes (parent->child1, parent->child2)
    ///   3. fork() -> child1
    ///   4. child1 calls unshare(all namespaces including NEWPID)
    ///   5. Parent writes uid_map / gid_map for child1
    ///   6. Parent adds child1 to cgroup
    ///   7. Parent sets up host-side networking, moves veth into child1's netns
    ///   8. Parent signals child1 to proceed
    ///   9. Parent waits for child1 (the "init" shim)
    ///
    /// Child1 (first fork, lives in new user/net/mnt/uts/ipc namespaces):
    ///   1. Waits for parent signal
    ///   2. fork() -> grandchild (this fork enters the new PID namespace)
    ///   3. Waits for grandchild, exits with its status
    ///
    /// Grandchild (PID 1 inside the new PID namespace):
    ///   1. Waits for parent signal (second pipe)
    ///   2. Sets up rootfs (pivot_root, mount /proc, /dev, /tmp)
    ///   3. Changes to workdir
    ///   4. Drops privileges to uid/gid 1000
    ///   5. execve(entrypoint)
    /// ```
    pub fn start(config: &NativeContainerConfig) -> Result<Self> {
        tracing::info!(name = %config.name, "Starting native container");

        // --- Step 1: Create cgroup with resource limits ---
        let cpu_quota_us = (config.cpu_millicores as u64) * 1000;
        let cgroup = Cgroup::create(
            &config.name,
            &CgroupLimits {
                memory_bytes: config.memory_bytes,
                cpu_quota_us,
                cpu_period_us: 100_000,
                pids_max: config.pids_max,
                io_max_read_bps: Some(100 * 1024 * 1024), // 100 MB/s read
                io_max_write_bps: Some(50 * 1024 * 1024), // 50 MB/s write
            },
        )?;

        // --- Step 2: Create sync pipes ---
        // pipe1: parent -> child1 (tells child1 that uid/gid maps + cgroup + network are ready)
        // pipe2: parent -> grandchild (tells grandchild that veth has been moved in)
        let pipe1 = SyncPipe::new()?;
        let pipe2 = SyncPipe::new()?;
        // child1 -> parent: namespaces exist, so uid/gid maps can be written
        let ns_ready = SyncPipe::new()?;

        // --- Step 3: First fork ---
        let child1_pid = match unsafe { fork() } {
            Ok(ForkResult::Child) => {
                // === CHILD1 PROCESS ===
                // Close write ends we don't own
                pipe1.close_write();
                pipe2.close_write();
                ns_ready.close_read();

                child1_entry(config, &pipe1, &pipe2, &ns_ready);
            }
            Ok(ForkResult::Parent { child }) => child,
            Err(e) => {
                anyhow::bail!("fork() failed: {}", e);
            }
        };

        // === PARENT CONTINUES ===
        // Close read ends we don't own
        pipe1.close_read();
        pipe2.close_read();
        ns_ready.close_write();
        if let Err(e) = ns_ready.wait() {
            let _ = nix::sys::signal::kill(child1_pid, nix::sys::signal::Signal::SIGKILL);
            anyhow::bail!("container namespace setup failed: {}", e);
        }

        // --- Step 5: Write uid_map / gid_map for child1 ---
        let host_uid = nix::unistd::getuid().as_raw();
        let host_gid = nix::unistd::getgid().as_raw();

        // Map host uid/gid -> 0 inside the namespace so the child runs as
        // root for setup.  It will drop to uid 1000 before execve.
        // Also map uid 1000 so the privilege drop works.
        if let Err(e) = write_two_entry_uid_map(child1_pid, host_uid) {
            let _ = nix::sys::signal::kill(child1_pid, nix::sys::signal::Signal::SIGKILL);
            return Err(e);
        }
        if let Err(e) = write_two_entry_gid_map(child1_pid, host_gid) {
            let _ = nix::sys::signal::kill(child1_pid, nix::sys::signal::Signal::SIGKILL);
            return Err(e);
        }

        // --- Step 6: Add child1 to cgroup BEFORE it runs anything ---
        if let Err(e) = cgroup.add_process(child1_pid.as_raw() as u32) {
            let _ = nix::sys::signal::kill(child1_pid, nix::sys::signal::Signal::SIGKILL);
            return Err(e);
        }

        // --- Step 7: Set up host-side networking and move veth ---
        let network = ContainerNetwork::setup_host_side(&NetworkConfig {
            container_name: config.name.clone(),
            allowed_ports: config
                .ports
                .iter()
                .map(|(host, container)| PortForward {
                    host_port: *host,
                    container_port: *container,
                })
                .collect(),
            deny_all_outbound: true,
            allowed_outbound: config.allowed_outbound.clone(),
            broker_port: config.broker_port,
        })
        .inspect_err(|_| {
            let _ = nix::sys::signal::kill(child1_pid, nix::sys::signal::Signal::SIGKILL);
        })?;

        if let Err(e) = network.move_veth_to_netns(child1_pid.as_raw() as u32, &config.name) {
            let _ = nix::sys::signal::kill(child1_pid, nix::sys::signal::Signal::SIGKILL);
            return Err(e);
        }

        // --- Step 8: Signal child1 to proceed ---
        pipe1.signal().map_err(|e| {
            let _ = nix::sys::signal::kill(child1_pid, nix::sys::signal::Signal::SIGKILL);
            anyhow::anyhow!("Failed to signal child1: {}", e)
        })?;

        // Also signal pipe2 so grandchild can proceed (network is ready)
        pipe2.signal().map_err(|e| {
            let _ = nix::sys::signal::kill(child1_pid, nix::sys::signal::Signal::SIGKILL);
            anyhow::anyhow!("Failed to signal grandchild: {}", e)
        })?;

        let pid = child1_pid.as_raw() as u32;
        tracing::info!(name = %config.name, pid, ip = %network.container_ip(), "Native container started");

        Ok(Self {
            pid,
            name: config.name.clone(),
            cgroup,
            reaped: false,
            network,
        })
    }

    /// Wait for the container to exit and return its exit code.
    pub fn wait(&self) -> Result<i32> {
        let status = waitpid(Pid::from_raw(self.pid as i32), None)
            .map_err(|e| anyhow::anyhow!("Failed to wait for container process: {}", e))?;

        match status {
            nix::sys::wait::WaitStatus::Exited(_, code) => Ok(code),
            nix::sys::wait::WaitStatus::Signaled(_, signal, _) => Ok(128 + signal as i32),
            _ => Ok(-1),
        }
    }

    /// Reap the init process if it has exited, without blocking. Returns its
    /// exit code once it is gone.
    pub fn try_wait(&mut self) -> Result<Option<i32>> {
        if self.reaped {
            return Ok(Some(-1));
        }
        let status = waitpid(
            Pid::from_raw(self.pid as i32),
            Some(nix::sys::wait::WaitPidFlag::WNOHANG),
        )
        .map_err(|e| anyhow::anyhow!("Failed to poll container process: {}", e))?;
        let code = match status {
            nix::sys::wait::WaitStatus::StillAlive => return Ok(None),
            nix::sys::wait::WaitStatus::Exited(_, code) => code,
            nix::sys::wait::WaitStatus::Signaled(_, signal, _) => 128 + signal as i32,
            _ => return Ok(None),
        };
        self.reaped = true;
        Ok(Some(code))
    }

    /// Send SIGKILL to the container init process.
    pub fn kill(&self) -> Result<()> {
        nix::sys::signal::kill(
            Pid::from_raw(self.pid as i32),
            nix::sys::signal::Signal::SIGKILL,
        )
        .map_err(|e| anyhow::anyhow!("Failed to kill container PID {}: {}", self.pid, e))?;
        Ok(())
    }

    /// Send SIGTERM to request a graceful shutdown.
    pub fn signal_stop(&self) -> Result<()> {
        nix::sys::signal::kill(
            Pid::from_raw(self.pid as i32),
            nix::sys::signal::Signal::SIGTERM,
        )
        .map_err(|e| anyhow::anyhow!("Failed to signal container PID {}: {}", self.pid, e))?;
        Ok(())
    }
}

impl Drop for NativeContainer {
    fn drop(&mut self) {
        // ContainerNetwork::drop handles iptables cleanup and veth deletion.
        // Cgroup::drop handles cgroup directory removal.
        // We just make sure the child is dead.
        if self.reaped {
            return;
        }
        let _ = nix::sys::signal::kill(
            Pid::from_raw(self.pid as i32),
            nix::sys::signal::Signal::SIGKILL,
        );
        let _ = waitpid(Pid::from_raw(self.pid as i32), None);
    }
}

// ---------------------------------------------------------------------------
// Child1 entry point (runs after first fork, BEFORE entering PID namespace)
// ---------------------------------------------------------------------------

/// This function runs in the first child and never returns.
fn child1_entry(
    config: &NativeContainerConfig,
    pipe1: &SyncPipe,
    pipe2: &SyncPipe,
    ns_ready: &SyncPipe,
) -> ! {
    // Die if parent process exits (prevents orphaned containers)
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
    }

    // Enter all namespaces (including CLONE_NEWPID which applies on next fork)
    let ns_config = NamespaceConfig {
        hostname: config.name.clone(),
        uid: 1000,
        gid: 1000,
    };
    if let Err(e) = namespace::enter_namespaces(&ns_config) {
        eprintln!("qontain: namespace setup failed: {}", e);
        std::process::exit(1);
    }
    if let Err(e) = ns_ready.signal() {
        eprintln!("qontain: failed to signal parent: {}", e);
        std::process::exit(1);
    }

    // Wait for parent to set up uid/gid maps, cgroup, and network
    if let Err(e) = pipe1.wait() {
        eprintln!("qontain: failed to wait for parent signal: {}", e);
        std::process::exit(1);
    }

    // Second fork: the new child will be PID 1 in the new PID namespace
    match unsafe { fork() } {
        Ok(ForkResult::Child) => {
            // === GRANDCHILD (PID 1 in new PID namespace) ===
            grandchild_entry(config, pipe2);
        }
        Ok(ForkResult::Parent { child }) => {
            // Child1 becomes the "init shim": forward stop signals to the
            // workload (so `qontain stop` is graceful) and wait for it.
            forward_stop_signals_to(child);
            loop {
                match waitpid(child, None) {
                    Ok(nix::sys::wait::WaitStatus::Exited(_, code)) => {
                        std::process::exit(code);
                    }
                    Ok(nix::sys::wait::WaitStatus::Signaled(_, sig, _)) => {
                        std::process::exit(128 + sig as i32);
                    }
                    Ok(_) | Err(nix::errno::Errno::EINTR) => continue,
                    Err(e) => {
                        eprintln!("qontain: waitpid for grandchild failed: {}", e);
                        std::process::exit(1);
                    }
                }
            }
        }
        Err(e) => {
            eprintln!("qontain: second fork failed: {}", e);
            std::process::exit(1);
        }
    }
}

static WORKLOAD_PID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

extern "C" fn forward_signal(signal: libc::c_int) {
    let pid = WORKLOAD_PID.load(std::sync::atomic::Ordering::Relaxed);
    if pid > 0 {
        unsafe {
            libc::kill(pid, signal);
        }
    }
}

fn forward_stop_signals_to(workload: Pid) {
    WORKLOAD_PID.store(workload.as_raw(), std::sync::atomic::Ordering::Relaxed);
    use nix::sys::signal::{SigHandler, Signal, signal};
    for sig in [Signal::SIGTERM, Signal::SIGINT, Signal::SIGHUP] {
        unsafe {
            let _ = signal(sig, SigHandler::Handler(forward_signal));
        }
    }
}

// ---------------------------------------------------------------------------
// Grandchild entry point (PID 1 inside the new PID namespace)
// ---------------------------------------------------------------------------

/// This function runs as PID 1 inside the new PID namespace and never returns.
fn grandchild_entry(config: &NativeContainerConfig, pipe2: &SyncPipe) -> ! {
    // Set PR_SET_PDEATHSIG so we get killed if the parent dies
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
    }

    // Wait for parent to finish moving veth into our netns
    if let Err(e) = pipe2.wait() {
        eprintln!("qontain: grandchild failed to wait for parent: {}", e);
        std::process::exit(1);
    }

    if let Some(vmm) = &config.vmm {
        exec_vmm(config, vmm);
    }

    // Set up rootfs with pivot_root, mount /proc, /dev, /tmp
    let rootfs_config = RootfsConfig {
        root_path: config.root_path.clone(),
        read_only_root: false,
        mounts: config
            .volumes
            .iter()
            .map(|(host, container, ro)| BindMount {
                host_path: host.clone(),
                container_path: container.clone(),
                read_only: *ro,
            })
            .collect(),
    };
    if let Err(e) = setup_rootfs(&rootfs_config) {
        eprintln!("qontain: rootfs setup failed: {}", e);
        std::process::exit(1);
    }

    // Change to workdir
    if let Err(e) = std::env::set_current_dir(&config.workdir) {
        eprintln!("qontain: failed to set workdir: {}", e);
        std::process::exit(1);
    }

    // Drop privileges from root (uid 0 inside ns) to uid 1000
    if let Err(e) = namespace::drop_privileges(1000, 1000) {
        eprintln!("qontain: failed to drop privileges: {}", e);
        std::process::exit(1);
    }
    rearm_parent_death_signal();

    // Apply seccomp filter (deny-by-default with allowlist)
    if let Err(e) = crate::seccomp::apply_container_seccomp_filter() {
        eprintln!("qontain: failed to apply seccomp filter: {}", e);
        std::process::exit(1);
    }

    // Exec the entrypoint
    let exec_path = match CString::new(config.entrypoint.as_str()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("qontain: invalid entrypoint path: {}", e);
            std::process::exit(1);
        }
    };

    let mut argv: Vec<CString> = vec![exec_path.clone()];
    for arg in &config.args {
        match CString::new(arg.as_str()) {
            Ok(a) => argv.push(a),
            Err(e) => {
                eprintln!("qontain: invalid argument: {}", e);
                std::process::exit(1);
            }
        }
    }

    let envp: Vec<CString> = config
        .env
        .iter()
        .filter_map(|e| CString::new(e.as_str()).ok())
        .collect();

    match nix::unistd::execve(&exec_path, &argv, &envp) {
        Ok(infallible) => match infallible {},
        Err(e) => {
            eprintln!("qontain: execve failed: {}", e);
            std::process::exit(1);
        }
    }
}

/// The kernel clears PR_SET_PDEATHSIG when the uid changes, so it has to be
/// set again after dropping privileges or the workload outlives qontain.
fn rearm_parent_death_signal() {
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
    }
}

/// libkrun cannot map volumes on Linux, so they are bind-mounted into the
/// guest root inside this sandbox's private mount namespace before the VMM
/// starts.
fn exec_vmm(config: &NativeContainerConfig, vmm: &VmmLaunch) -> ! {
    let mounts: Vec<BindMount> = config
        .volumes
        .iter()
        .map(|(host, container, ro)| BindMount {
            host_path: host.clone(),
            container_path: container.clone(),
            read_only: *ro,
        })
        .collect();
    let mounted = make_mounts_private()
        .and_then(|()| bind_volumes(std::path::Path::new(&config.root_path), &mounts));
    if let Err(e) = mounted {
        eprintln!("qontain: volume setup failed: {}", e);
        std::process::exit(1);
    }

    if let Err(e) = std::env::set_current_dir("/") {
        eprintln!("qontain: failed to set workdir: {}", e);
        std::process::exit(1);
    }
    if let Err(e) = namespace::drop_privileges(1000, 1000) {
        eprintln!("qontain: failed to drop privileges: {}", e);
        std::process::exit(1);
    }
    rearm_parent_death_signal();

    let to_cstrings = |items: &[String]| -> Vec<CString> {
        items
            .iter()
            .filter_map(|s| CString::new(s.as_str()).ok())
            .collect()
    };
    let program = match CString::new(vmm.program.as_str()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("qontain: invalid VMM path: {}", e);
            std::process::exit(1);
        }
    };
    let mut argv = vec![program.clone()];
    argv.extend(to_cstrings(&vmm.args));
    let envp = to_cstrings(&vmm.env);

    match nix::unistd::execve(&program, &argv, &envp) {
        Ok(infallible) => match infallible {},
        Err(e) => {
            eprintln!("qontain: VMM execve failed: {}", e);
            std::process::exit(1);
        }
    }
}

// ---------------------------------------------------------------------------
// uid/gid map helpers
// ---------------------------------------------------------------------------

/// Write a uid_map with two entries: map host uid -> 0 (root) inside the
/// namespace AND map a synthetic range so uid 1000 exists for privilege drop.
///
/// If the host uid is already 0 we only need one entry for 0->0 and one
/// for 1000->1000.
fn write_two_entry_uid_map(pid: Pid, host_uid: u32) -> Result<()> {
    // With unprivileged user namespaces we can only map our own uid.
    // We map it to 0 inside so the child can do setup as root, and
    // we map uid 1000 to the same host uid as well (allowed because
    // it's the same backing uid). Actually, the kernel only allows
    // mapping a host uid once. So we use a single-entry map to 0
    // and then setuid(1000) will fail because 1000 is unmapped.
    //
    // The correct approach for unprivileged user namespaces:
    //   - Map host_uid -> 0 (single entry)
    //   - The child "drops privileges" by simply continuing as uid 0
    //     inside the namespace (which maps to the unprivileged host uid)
    //
    // But if we ARE root on the host, we can write a multi-line map.
    if host_uid == 0 {
        // Running as root: map both 0->0 and 1000->1000
        let map = "0 0 1\n1000 1000 1\n";
        std::fs::write(format!("/proc/{}/uid_map", pid), map)
            .map_err(|e| anyhow::anyhow!("Failed to write uid_map for PID {}: {}", pid, e))?;
    } else {
        // Unprivileged: can only map our uid -> 0
        let map = format!("0 {} 1\n", host_uid);
        std::fs::write(format!("/proc/{}/uid_map", pid), &map)
            .map_err(|e| anyhow::anyhow!("Failed to write uid_map for PID {}: {}", pid, e))?;
    }
    Ok(())
}

fn write_two_entry_gid_map(pid: Pid, host_gid: u32) -> Result<()> {
    // Must deny setgroups first
    std::fs::write(format!("/proc/{}/setgroups", pid), "deny\n")
        .map_err(|e| anyhow::anyhow!("Failed to write setgroups for PID {}: {}", pid, e))?;

    if host_gid == 0 {
        let map = "0 0 1\n1000 1000 1\n";
        std::fs::write(format!("/proc/{}/gid_map", pid), map)
            .map_err(|e| anyhow::anyhow!("Failed to write gid_map for PID {}: {}", pid, e))?;
    } else {
        let map = format!("0 {} 1\n", host_gid);
        std::fs::write(format!("/proc/{}/gid_map", pid), &map)
            .map_err(|e| anyhow::anyhow!("Failed to write gid_map for PID {}: {}", pid, e))?;
    }
    Ok(())
}
