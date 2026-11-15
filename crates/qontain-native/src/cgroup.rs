//! An agent's cgroup v2 group and its resource limits.

use anyhow::{Result, anyhow, bail};
use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// cgroup v2 CPU accounting period.
pub const CPU_PERIOD_US: u64 = 100_000;
/// The kernel rejects quotas below 1ms.
const MIN_CPU_QUOTA_US: u64 = 1_000;
/// Millicores in one CPU.
const MILLICORES_PER_CPU: u64 = 1000;
/// Default per-device I/O bandwidth limits for an agent.
pub const DEFAULT_IO_READ_BPS: u64 = 100 * 1024 * 1024;
pub const DEFAULT_IO_WRITE_BPS: u64 = 50 * 1024 * 1024;
/// memory.high as a percentage of memory.max: the kernel starts reclaiming
/// and throttling there, before the OOM killer at memory.max.
const MEMORY_HIGH_PERCENT: u64 = 90;
const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const QONTAIN_CGROUP: &str = "qontain";
/// Where sysfs names block devices by `major:minor`.
const SYS_DEV_BLOCK: &str = "/sys/dev/block";
/// Controllers an agent's limits need, enabled for the groups below ours.
const REQUIRED_CONTROLLERS: [&str; 3] = ["cpu", "memory", "pids"];
/// The io controller, which not every kernel or hierarchy offers.
const IO_CONTROLLER: &str = "io";
/// The value of a limit that is not limited.
const UNLIMITED: &str = "max";
/// How long Drop waits for killed processes to leave the cgroup.
const REMOVE_RETRIES: u32 = 100;
const REMOVE_RETRY_DELAY: Duration = Duration::from_millis(10);

/// CPU quota per period for a share of CPUs given in millicores
/// (1000 = one CPU).
pub fn cpu_quota_us(millicores: u32, period_us: u64) -> u64 {
    (u64::from(millicores) * period_us / MILLICORES_PER_CPU).max(MIN_CPU_QUOTA_US)
}

/// A whole block device, as io.max addresses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlockDevice {
    pub major: u32,
    pub minor: u32,
}

impl BlockDevice {
    /// The disk backing the filesystem `path` lives on. A partition maps to
    /// its disk, since io.max only takes whole devices. None for
    /// filesystems without one (tmpfs, overlay, btrfs subvolumes, NFS).
    pub fn backing(path: &Path) -> Option<Self> {
        Self::backing_in(Path::new(SYS_DEV_BLOCK), path)
    }

    /// [`Self::backing`], with sysfs's block devices at `sys_dev_block`.
    fn backing_in(sys_dev_block: &Path, path: &Path) -> Option<Self> {
        let dev = fs::metadata(path).ok()?.dev();
        let (major, minor) = (libc::major(dev), libc::minor(dev));
        let sys = sys_dev_block.join(format!("{major}:{minor}"));
        if !sys.exists() {
            return None;
        }
        if !sys.join("partition").exists() {
            return Some(Self { major, minor });
        }
        let disk = fs::canonicalize(&sys).ok()?.parent()?.join("dev");
        let (major, minor) = fs::read_to_string(disk)
            .ok()?
            .trim()
            .split_once(':')
            .and_then(|(major, minor)| Some((major.parse().ok()?, minor.parse().ok()?)))?;
        Some(Self { major, minor })
    }

    fn io_max_line(&self, read_bps: Option<u64>, write_bps: Option<u64>) -> String {
        let limit = |v: Option<u64>| v.map_or(UNLIMITED.to_string(), |v| v.to_string());
        format!(
            "{}:{} rbps={} wbps={}",
            self.major,
            self.minor,
            limit(read_bps),
            limit(write_bps)
        )
    }
}

/// Resource limits enforced via cgroup v2.
#[derive(Debug, Clone)]
pub struct CgroupLimits {
    pub memory_bytes: u64,
    pub cpu_quota_us: u64,
    pub cpu_period_us: u64,
    pub pids_max: u64,
    pub io_max_read_bps: Option<u64>,
    pub io_max_write_bps: Option<u64>,
    /// Devices the I/O limits apply to.
    pub io_devices: Vec<BlockDevice>,
}

impl CgroupLimits {
    fn limits_io(&self) -> bool {
        self.io_max_read_bps.is_some() || self.io_max_write_bps.is_some()
    }
}

/// The interface files that apply `limits`, with their values, in writing
/// order: swap only where the kernel accounts it, I/O only where the io
/// controller is enabled, and io.max once per device (it takes one per
/// write).
fn limit_settings(
    limits: &CgroupLimits,
    swap_accounted: bool,
    io_enabled: bool,
) -> Vec<(&'static str, String)> {
    let mut settings = vec![
        ("memory.max", limits.memory_bytes.to_string()),
        ("memory.high", memory_high(limits.memory_bytes).to_string()),
    ];
    if swap_accounted {
        settings.push(("memory.swap.max", "0".to_string()));
    }
    settings.push((
        "cpu.max",
        format!("{} {}", limits.cpu_quota_us, limits.cpu_period_us),
    ));
    settings.push(("pids.max", limits.pids_max.to_string()));
    if io_enabled && limits.limits_io() {
        settings.extend(limits.io_devices.iter().map(|device| {
            (
                "io.max",
                device.io_max_line(limits.io_max_read_bps, limits.io_max_write_bps),
            )
        }));
    }
    settings
}

/// Whether `limits` ask for I/O limits the hierarchy cannot apply.
fn io_unthrottled(limits: &CgroupLimits, io_enabled: bool) -> bool {
    limits.limits_io() && !io_enabled
}

fn memory_high(memory_max: u64) -> u64 {
    memory_max / 100 * MEMORY_HIGH_PERCENT
}

/// A cgroup v2 group under /sys/fs/cgroup/qontain. Dropping it kills every
/// process still in it and removes it.
pub struct Cgroup {
    path: PathBuf,
}

impl Cgroup {
    /// Create `/sys/fs/cgroup/qontain/<name>` and write the limits before
    /// any process joins.
    pub fn create(name: &str, limits: &CgroupLimits) -> Result<Self> {
        Self::create_in(Path::new(CGROUP_ROOT), name, limits)
    }

    /// [`Self::create`] in the hierarchy mounted at `root`.
    fn create_in(root: &Path, name: &str, limits: &CgroupLimits) -> Result<Self> {
        crate::validate_name(name)?;
        if !root.join("cgroup.controllers").exists() {
            bail!(
                "cgroup v2 not found at {}; qontain native isolation \
                 requires the unified hierarchy (Linux 4.15+)",
                root.display()
            );
        }
        let parent = root.join(QONTAIN_CGROUP);
        fs::create_dir_all(&parent)
            .map_err(|e| anyhow!("Failed to create cgroup at {}: {e}", parent.display()))?;
        let io_enabled = enable_child_controllers(&parent)?;

        let path = parent.join(name);
        if path.exists() {
            // Left by a run that died without cleaning up.
            drop(Self { path: path.clone() });
        }
        fs::create_dir(&path)
            .map_err(|e| anyhow!("Failed to create cgroup at {}: {e}", path.display()))?;
        // From here on an early return removes the cgroup.
        let cgroup = Self { path };

        if io_unthrottled(limits, io_enabled) {
            tracing::warn!(
                name,
                "io controller unavailable; agent I/O is not throttled"
            );
        }
        let swap_accounted = cgroup.path.join("memory.swap.max").exists();
        for (file, value) in limit_settings(limits, swap_accounted, io_enabled) {
            cgroup.write(file, &value)?;
        }

        tracing::info!(
            name,
            memory_bytes = limits.memory_bytes,
            cpu_quota_us = limits.cpu_quota_us,
            pids_max = limits.pids_max,
            io_devices = limits.io_devices.len(),
            "Cgroup created with limits applied"
        );
        Ok(cgroup)
    }

    fn write(&self, file: &str, value: &str) -> Result<()> {
        fs::write(self.path.join(file), value)
            .map_err(|e| anyhow!("Failed to set {file} to {value:?}: {e}"))
    }

    /// Add a process to this cgroup. Call before the process runs anything
    /// the limits should cover.
    pub fn add_process(&self, pid: u32) -> Result<()> {
        self.write("cgroup.procs", &pid.to_string())
            .map_err(|e| anyhow!("Failed to add PID {pid} to cgroup: {e}"))?;
        tracing::debug!(pid, cgroup = %self.path.display(), "Process added to cgroup");
        Ok(())
    }

    /// Return the filesystem path of this cgroup.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// SIGKILL every process in the cgroup at `path`, from any thread:
/// cgroup.kill (Linux 5.14+), or each pid in cgroup.procs on older kernels.
pub(crate) fn kill_all_in(path: &Path) {
    // Interface files cannot be created: only open one the kernel has.
    let killed = fs::OpenOptions::new()
        .write(true)
        .open(path.join("cgroup.kill"))
        .and_then(|mut kill| kill.write_all(b"1"));
    if killed.is_ok() {
        return;
    }
    let Ok(procs) = fs::read_to_string(path.join("cgroup.procs")) else {
        return;
    };
    for pid in procs
        .lines()
        .filter_map(|l| l.trim().parse::<libc::pid_t>().ok())
    {
        // SAFETY: kill takes integers; the pids are the cgroup's members.
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        // rmdir fails with EBUSY until the killed processes have exited, and
        // processes forked meanwhile need killing too.
        for _ in 0..REMOVE_RETRIES {
            kill_all_in(&self.path);
            match fs::remove_dir(&self.path) {
                Ok(()) => return,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
                Err(_) => std::thread::sleep(REMOVE_RETRY_DELAY),
            }
        }
        tracing::warn!(path = %self.path.display(), "Failed to remove cgroup; processes are still in it");
    }
}

/// A cgroup v2 child only gets `memory.max`, `cpu.max` and `pids.max` if its
/// parent lists those controllers in `cgroup.subtree_control`. Returns
/// whether the optional io controller is enabled too.
fn enable_child_controllers(parent: &Path) -> Result<bool> {
    let control = parent.join("cgroup.subtree_control");
    for controller in REQUIRED_CONTROLLERS {
        fs::write(&control, format!("+{controller}")).map_err(|e| {
            anyhow!(
                "Failed to enable {controller} controller in {}: {e}",
                control.display()
            )
        })?;
    }
    Ok(fs::write(&control, format!("+{IO_CONTROLLER}")).is_ok())
}

#[cfg(test)]
mod tests;
