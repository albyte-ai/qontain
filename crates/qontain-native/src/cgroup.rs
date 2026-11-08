use anyhow::{Result, anyhow, bail};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// cgroup v2 CPU accounting period.
pub const CPU_PERIOD_US: u64 = 100_000;
/// The kernel rejects quotas below 1ms.
const MIN_CPU_QUOTA_US: u64 = 1_000;
/// Default per-device I/O bandwidth limits for an agent.
pub const DEFAULT_IO_READ_BPS: u64 = 100 * 1024 * 1024;
pub const DEFAULT_IO_WRITE_BPS: u64 = 50 * 1024 * 1024;
/// memory.high as a percentage of memory.max: the kernel starts reclaiming
/// and throttling there, before the OOM killer at memory.max.
const MEMORY_HIGH_PERCENT: u64 = 90;
const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const QONTAIN_CGROUP: &str = "qontain";
/// How long Drop waits for killed processes to leave the cgroup.
const REMOVE_RETRIES: u32 = 100;
const REMOVE_RETRY_DELAY: Duration = Duration::from_millis(10);

/// CPU quota per period for a share of CPUs given in millicores
/// (1000 = one CPU).
pub fn cpu_quota_us(millicores: u32, period_us: u64) -> u64 {
    (u64::from(millicores) * period_us / 1000).max(MIN_CPU_QUOTA_US)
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
        let dev = fs::metadata(path).ok()?.dev();
        let (major, minor) = (libc::major(dev), libc::minor(dev));
        let sys = PathBuf::from(format!("/sys/dev/block/{major}:{minor}"));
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
        let limit = |v: Option<u64>| v.map_or("max".to_string(), |v| v.to_string());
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

/// A cgroup v2 group under /sys/fs/cgroup/qontain. Dropping it kills every
/// process still in it and removes it.
pub struct Cgroup {
    path: PathBuf,
}

impl Cgroup {
    /// Create `/sys/fs/cgroup/qontain/<name>` and write the limits before
    /// any process joins.
    pub fn create(name: &str, limits: &CgroupLimits) -> Result<Self> {
        crate::validate_name(name)?;
        let root = Path::new(CGROUP_ROOT);
        if !root.join("cgroup.controllers").exists() {
            bail!(
                "cgroup v2 not found at {CGROUP_ROOT}; qontain native isolation \
                 requires the unified hierarchy (Linux 4.15+)"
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

        cgroup.write("memory.max", &limits.memory_bytes.to_string())?;
        cgroup.write(
            "memory.high",
            &(limits.memory_bytes / 100 * MEMORY_HIGH_PERCENT).to_string(),
        )?;
        // Present only when the kernel accounts swap.
        if cgroup.path.join("memory.swap.max").exists() {
            cgroup.write("memory.swap.max", "0")?;
        }
        cgroup.write(
            "cpu.max",
            &format!("{} {}", limits.cpu_quota_us, limits.cpu_period_us),
        )?;
        cgroup.write("pids.max", &limits.pids_max.to_string())?;

        let wants_io = limits.io_max_read_bps.is_some() || limits.io_max_write_bps.is_some();
        if wants_io && !io_enabled {
            tracing::warn!(
                name,
                "io controller unavailable; agent I/O is not throttled"
            );
        } else if wants_io {
            // io.max takes one device per write.
            for device in &limits.io_devices {
                cgroup.write(
                    "io.max",
                    &device.io_max_line(limits.io_max_read_bps, limits.io_max_write_bps),
                )?;
            }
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

    /// SIGKILL every process in the cgroup: cgroup.kill (Linux 5.14+), or
    /// each pid in cgroup.procs on older kernels.
    fn kill_all(&self) {
        kill_all_in(&self.path);
    }
}

/// [`Cgroup::kill_all`] for the cgroup at `path`, from a thread that does
/// not own it.
pub(crate) fn kill_all_in(path: &Path) {
    if fs::write(path.join("cgroup.kill"), "1").is_ok() {
        return;
    }
    if let Ok(procs) = fs::read_to_string(path.join("cgroup.procs")) {
        for pid in procs
            .lines()
            .filter_map(|l| l.trim().parse::<libc::pid_t>().ok())
        {
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        // rmdir fails with EBUSY until the killed processes have exited, and
        // processes forked meanwhile need killing too.
        for _ in 0..REMOVE_RETRIES {
            self.kill_all();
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
    for controller in ["cpu", "memory", "pids"] {
        fs::write(&control, format!("+{controller}")).map_err(|e| {
            anyhow!(
                "Failed to enable {controller} controller in {}: {e}",
                control.display()
            )
        })?;
    }
    Ok(fs::write(&control, "+io").is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_is_millicores_of_the_period() {
        assert_eq!(cpu_quota_us(500, CPU_PERIOD_US), 50_000);
        assert_eq!(cpu_quota_us(1000, CPU_PERIOD_US), 100_000);
        assert_eq!(cpu_quota_us(2500, CPU_PERIOD_US), 250_000);
        assert_eq!(cpu_quota_us(0, CPU_PERIOD_US), MIN_CPU_QUOTA_US);
    }

    #[test]
    fn io_max_lines_name_one_device() {
        let device = BlockDevice {
            major: 259,
            minor: 0,
        };
        assert_eq!(device.io_max_line(Some(10), None), "259:0 rbps=10 wbps=max");
    }

    #[test]
    fn devices_without_a_disk_have_no_backing_device() {
        assert_eq!(BlockDevice::backing(Path::new("/proc")), None);
        assert_eq!(BlockDevice::backing(Path::new("/nonexistent/x")), None);
    }

    #[test]
    fn a_partition_maps_to_its_whole_disk() {
        // Whatever backs / here, it must not be a partition: io.max rejects
        // partitions.
        if let Some(device) = BlockDevice::backing(Path::new("/")) {
            let sys = format!("/sys/dev/block/{}:{}", device.major, device.minor);
            assert!(!Path::new(&sys).join("partition").exists(), "{sys}");
        }
    }

    #[test]
    fn cgroup_names_cannot_escape_the_qontain_group() {
        let limits = CgroupLimits {
            memory_bytes: 1 << 20,
            cpu_quota_us: 1000,
            cpu_period_us: CPU_PERIOD_US,
            pids_max: 1,
            io_max_read_bps: None,
            io_max_write_bps: None,
            io_devices: vec![],
        };
        for name in ["", ".", "..", "../escape", "a/b"] {
            let err = Cgroup::create(name, &limits).err().expect(name).to_string();
            assert!(err.contains("name"), "{name}: {err}");
        }
    }
}
