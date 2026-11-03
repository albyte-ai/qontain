use anyhow::Result;
use std::fs;
use std::path::{Path, PathBuf};

/// Resource limits enforced via cgroupv2.
pub struct CgroupLimits {
    pub memory_bytes: u64,
    pub cpu_quota_us: u64,
    pub cpu_period_us: u64,
    pub pids_max: u64,
    pub io_max_read_bps: Option<u64>,
    pub io_max_write_bps: Option<u64>,
}

/// A cgroupv2 group that cleans itself up on drop.
pub struct Cgroup {
    path: PathBuf,
}

impl Cgroup {
    /// Create a new cgroup under `/sys/fs/cgroup/qontain/<name>` and write
    /// resource limits **before** any process is added.
    pub fn create(name: &str, limits: &CgroupLimits) -> Result<Self> {
        let base = cgroup_base_path()?;
        let parent = base.join("qontain");
        let path = parent.join(name);

        fs::create_dir_all(&parent)
            .map_err(|e| anyhow::anyhow!("Failed to create cgroup at {:?}: {}", parent, e))?;
        enable_child_controllers(&parent)?;

        fs::create_dir_all(&path)
            .map_err(|e| anyhow::anyhow!("Failed to create cgroup at {:?}: {}", path, e))?;

        // Memory limit
        let memory_max = path.join("memory.max");
        fs::write(&memory_max, limits.memory_bytes.to_string())
            .map_err(|e| anyhow::anyhow!("Failed to set memory.max: {}", e))?;

        // CPU limit (quota/period)
        let cpu_max = path.join("cpu.max");
        let cpu_value = format!("{} {}", limits.cpu_quota_us, limits.cpu_period_us);
        fs::write(&cpu_max, &cpu_value)
            .map_err(|e| anyhow::anyhow!("Failed to set cpu.max: {}", e))?;

        // PID limit
        let pids_max = path.join("pids.max");
        fs::write(&pids_max, limits.pids_max.to_string())
            .map_err(|e| anyhow::anyhow!("Failed to set pids.max: {}", e))?;

        // I/O bandwidth limits (optional, best-effort — requires io controller)
        if limits.io_max_read_bps.is_some() || limits.io_max_write_bps.is_some() {
            let io_max = path.join("io.max");
            if io_max.exists() {
                let read_limit = limits
                    .io_max_read_bps
                    .map_or("max".to_string(), |v| v.to_string());
                let write_limit = limits
                    .io_max_write_bps
                    .map_or("max".to_string(), |v| v.to_string());
                // Format: "MAJ:MIN rbps=X wbps=Y" — use 0:0 as wildcard is not
                // supported, so we apply to all block devices found in the cgroup.
                // For simplicity, write the limit for device 8:0 (common for /dev/sda)
                // and 259:0 (common for NVMe).  The kernel ignores entries for
                // non-existent devices.
                let io_value = format!(
                    "8:0 rbps={} wbps={}\n259:0 rbps={} wbps={}\n",
                    read_limit, write_limit, read_limit, write_limit
                );
                let _ = fs::write(&io_max, &io_value);
            }
        }

        tracing::info!(
            name,
            memory_bytes = limits.memory_bytes,
            cpu_quota_us = limits.cpu_quota_us,
            pids_max = limits.pids_max,
            "Cgroup created with limits applied"
        );

        Ok(Self { path })
    }

    /// Add a process to this cgroup.  Must be called **before** the child
    /// is signalled to proceed so that every instruction the child executes
    /// is already under the resource limits.
    pub fn add_process(&self, pid: u32) -> Result<()> {
        let procs = self.path.join("cgroup.procs");
        fs::write(&procs, pid.to_string())
            .map_err(|e| anyhow::anyhow!("Failed to add PID {} to cgroup: {}", pid, e))?;
        tracing::info!(pid, cgroup = %self.path.display(), "Process added to cgroup");
        Ok(())
    }

    /// Return the filesystem path of this cgroup.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        // The cgroup directory can only be removed when it has no processes.
        // If removal fails (processes still alive) we just log and move on;
        // a stale empty directory under /sys/fs/cgroup is harmless.
        if let Err(e) = fs::remove_dir(&self.path) {
            tracing::warn!(
                path = %self.path.display(),
                error = %e,
                "Failed to remove cgroup directory (processes may still be running)"
            );
        }
    }
}

fn cgroup_base_path() -> Result<PathBuf> {
    // cgroupv2 unified hierarchy
    let v2_path = PathBuf::from("/sys/fs/cgroup");
    if v2_path.join("cgroup.controllers").exists() {
        return Ok(v2_path);
    }

    anyhow::bail!(
        "cgroupv2 not found at /sys/fs/cgroup. \
         qontain native isolation requires cgroupv2 (Linux 4.15+)"
    )
}

/// A cgroup v2 child only gets `memory.max`, `cpu.max` and `pids.max` if its
/// parent lists those controllers in `cgroup.subtree_control`.
fn enable_child_controllers(parent: &Path) -> Result<()> {
    let control = parent.join("cgroup.subtree_control");
    for controller in ["cpu", "memory", "pids"] {
        fs::write(&control, format!("+{controller}")).map_err(|e| {
            anyhow::anyhow!(
                "Failed to enable {controller} controller in {:?}: {}",
                control,
                e
            )
        })?;
    }
    let _ = fs::write(&control, "+io");
    Ok(())
}
