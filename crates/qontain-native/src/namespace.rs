//! Namespaces and identity.
//!
//! Each sandbox gets its own user namespace in which container ids
//! 0..65535 map to a host range nobody else uses: container root is not host
//! root, and the workload's uid (1000 by default) is not a host login user.
//! The range is derived from the sandbox's network slot, which is unique
//! among live sandboxes on the host, so two agents never share a host uid
//! and cannot signal or ptrace each other. A sandbox without a network (a
//! vsock-only VMM) has no slot; it holds an [`IdLease`] instead, from a
//! disjoint set of ranges.

use crate::child::{self, Fail, Stage};
use anyhow::{Result, anyhow, bail};
use std::os::fd::AsRawFd;
use std::path::Path;

/// First host id handed to sandboxes. Far above any login, system or
/// /etc/subuid range in common use.
pub const ID_MAP_BASE: u32 = 0x4000_0000;
/// Container ids each sandbox can use (0..ID_MAP_SIZE).
pub const ID_MAP_SIZE: u32 = 65_536;
/// Container uid and gid the workload runs as unless configured otherwise.
pub const DEFAULT_WORKLOAD_ID: u32 = 1000;
/// Where sandboxes without a network slot lock their [`IdLease`].
pub const ID_LEASE_DIR: &str = "/run/qontain/id-leases";
/// Lease ranges come after every network slot's (slots are a `u8`).
const LEASE_FIRST_RANGE: u32 = 256;
/// The leases handed out, like network slots 1..=254.
const LEASES: std::ops::RangeInclusive<u8> = 1..=254;
/// The lease directory is root's alone.
const LEASE_DIR_MODE: u32 = 0o700;
/// The highest capability number a 64-bit capability set can hold; the
/// kernel answers EINVAL for those above its own last one.
const LAST_CAPABILITY: libc::c_int = 63;

/// Namespaces the sandbox's first child creates once its host-side mounts
/// are in place. CLONE_NEWPID applies to its next fork, which is why the
/// sandbox forks again. The cgroup namespace is created later, after the
/// parent has moved the child into the agent's cgroup.
pub(crate) const NAMESPACE_FLAGS: libc::c_int = libc::CLONE_NEWUSER
    | libc::CLONE_NEWNS
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC;

/// A sandbox's uid and gid mapping: container 0..ID_MAP_SIZE to
/// host `host_base`..`host_base + ID_MAP_SIZE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdMap {
    host_base: u32,
}

impl IdMap {
    /// The range for slot `slot` (the sandbox's subnet id, 1..=254).
    pub fn for_slot(slot: u8) -> Self {
        Self::for_range(u32::from(slot))
    }

    /// The range for lease `lease` (1..=254), disjoint from every slot's.
    pub fn for_lease(lease: u8) -> Self {
        Self::for_range(LEASE_FIRST_RANGE + u32::from(lease))
    }

    fn for_range(index: u32) -> Self {
        Self {
            host_base: ID_MAP_BASE + index * ID_MAP_SIZE,
        }
    }

    /// The host id a container id is backed by.
    pub fn host_id(&self, container_id: u32) -> Option<u32> {
        (container_id < ID_MAP_SIZE).then(|| self.host_base + container_id)
    }

    fn map_line(&self) -> String {
        format!("0 {} {}\n", self.host_base, ID_MAP_SIZE)
    }

    /// Write uid_map and gid_map of `pid`'s user namespace. The caller is
    /// root on the host, so setgroups stays allowed and the workload can
    /// clear its supplementary groups.
    pub(crate) fn write(&self, pid: libc::pid_t) -> Result<()> {
        let line = self.map_line();
        for file in ["uid_map", "gid_map"] {
            std::fs::write(format!("/proc/{pid}/{file}"), &line)
                .map_err(|e| anyhow!("Failed to write {file} for PID {pid}: {e}"))?;
        }
        Ok(())
    }
}

/// An id range held by a sandbox that has no network slot: an exclusive
/// flock on `ID_LEASE_DIR/<n>`. The kernel drops the lock when the holder
/// exits, however it exits, so a crashed run never leaks a range.
pub struct IdLease {
    _file: std::fs::File,
    lease: u8,
}

impl IdLease {
    /// Take the lowest free lease.
    pub fn acquire() -> Result<Self> {
        Self::acquire_in(Path::new(ID_LEASE_DIR))
    }

    pub(crate) fn acquire_in(dir: &Path) -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(LEASE_DIR_MODE)
            .create(dir)
            .map_err(|e| anyhow!("Failed to create {}: {e}", dir.display()))?;
        for lease in LEASES {
            let path = dir.join(lease.to_string());
            let file = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(&path)
                .map_err(|e| anyhow!("Failed to open {}: {e}", path.display()))?;
            // SAFETY: flock on a descriptor `file` owns.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(Self { _file: file, lease });
            }
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EWOULDBLOCK) {
                bail!("Failed to lock {}: {error}", path.display());
            }
        }
        bail!("every id range for sandboxes without a network is in use")
    }

    /// The range this lease reserves.
    pub fn id_map(&self) -> IdMap {
        IdMap::for_lease(self.lease)
    }
}

/// Become root of the new user namespace once its maps exist. Creating a
/// user namespace does not change a process's ids: until it switches, the
/// sandbox's first child is still host uid 0 and passes owner checks on
/// root-owned host files. Capabilities in the namespace are kept, and so
/// is no capability outside it. Async-signal-safe.
pub(crate) fn become_namespace_root() -> Result<(), Fail> {
    // SAFETY: setgroups reads no groups when given none; the id calls take
    // integers.
    unsafe {
        child::check(libc::setgroups(0, std::ptr::null()), Stage::SetGroups)?;
        child::check(libc::setresgid(0, 0, 0), Stage::SetGid)?;
        child::check(libc::setresuid(0, 0, 0), Stage::SetUid)?;
    }
    Ok(())
}

/// Become the workload user: no supplementary groups, no capabilities in
/// the bounding or ambient sets, then the gid and uid. Async-signal-safe.
/// Changing uid from 0 clears the permitted and effective sets.
pub(crate) fn become_workload_user(uid: u32, gid: u32) -> Result<(), Fail> {
    drop_bounding_and_ambient_capabilities()?;
    // SAFETY: as in become_namespace_root.
    unsafe {
        child::check(libc::setgroups(0, std::ptr::null()), Stage::SetGroups)?;
        child::check(libc::setresgid(gid, gid, gid), Stage::SetGid)?;
        child::check(libc::setresuid(uid, uid, uid), Stage::SetUid)?;
    }
    // SAFETY: the id calls take no arguments; getgroups with a size of 0
    // only counts the groups and writes nothing.
    unsafe {
        if libc::getuid() != uid || libc::geteuid() != uid {
            return Err(Fail(Stage::SetUid, libc::EPERM));
        }
        if libc::getgroups(0, std::ptr::null_mut()) != 0 {
            return Err(Fail(Stage::SetGroups, libc::EPERM));
        }
    }
    Ok(())
}

/// Empty the bounding set, so no exec can gain a capability from a file,
/// and the ambient set. A kernel without ambient capabilities (before 4.3)
/// has none to clear.
fn drop_bounding_and_ambient_capabilities() -> Result<(), Fail> {
    let stage = Stage::DropCapabilities;
    for cap in 0..=LAST_CAPABILITY {
        // SAFETY: PR_CAPBSET_DROP takes integer arguments only.
        if unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) } == 0 {
            continue;
        }
        match child::errno() {
            // Past the kernel's last capability.
            libc::EINVAL => break,
            errno => return Err(Fail(stage, errno)),
        }
    }
    // SAFETY: as above.
    let cleared = unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        )
    };
    if cleared != 0 && child::errno() != libc::EINVAL {
        return Err(Fail::last(stage));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
