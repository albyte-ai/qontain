//! Namespaces and identity.
//!
//! Each sandbox gets its own user namespace in which container ids
//! 0..65535 map to a host range nobody else uses: container root is not host
//! root, and the workload's uid (1000 by default) is not a host login user.
//! The range is derived from the sandbox's network slot, which is unique
//! among live sandboxes on the host, so two agents never share a host uid
//! and cannot signal or ptrace each other.

use crate::child::{self, Fail, Stage};
use anyhow::{Result, anyhow};

/// First host id handed to sandboxes. Far above any login, system or
/// /etc/subuid range in common use.
pub const ID_MAP_BASE: u32 = 0x4000_0000;
/// Container ids each sandbox can use (0..ID_MAP_SIZE).
pub const ID_MAP_SIZE: u32 = 65_536;
/// Container uid and gid the workload runs as unless configured otherwise.
pub const DEFAULT_WORKLOAD_ID: u32 = 1000;

/// Identity of the workload inside the sandbox.
#[derive(Debug, Clone)]
pub struct NamespaceConfig {
    pub hostname: String,
    /// Container uid of the workload (mapped through the sandbox's IdMap).
    pub uid: u32,
    /// Container gid of the workload.
    pub gid: u32,
}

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
        Self {
            host_base: ID_MAP_BASE + u32::from(slot) * ID_MAP_SIZE,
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

/// Become root of the new user namespace once its maps exist. Creating a
/// user namespace does not change a process's ids: until it switches, the
/// sandbox's first child is still host uid 0 and passes owner checks on
/// root-owned host files. Capabilities in the namespace are kept, and so
/// is no capability outside it. Async-signal-safe.
pub(crate) fn become_namespace_root() -> Result<(), Fail> {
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
    unsafe {
        for cap in 0..=63 {
            libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0);
        }
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        );
        child::check(libc::setgroups(0, std::ptr::null()), Stage::SetGroups)?;
        child::check(libc::setresgid(gid, gid, gid), Stage::SetGid)?;
        child::check(libc::setresuid(uid, uid, uid), Stage::SetUid)?;
        if libc::getuid() != uid || libc::geteuid() != uid {
            return Err(Fail(Stage::SetUid, libc::EPERM));
        }
        if libc::getgroups(0, std::ptr::null_mut()) != 0 {
            return Err(Fail(Stage::SetGroups, libc::EPERM));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_get_disjoint_ranges_far_from_login_users() {
        let a = IdMap::for_slot(1);
        let b = IdMap::for_slot(2);
        assert_eq!(a.host_id(0), Some(ID_MAP_BASE + ID_MAP_SIZE));
        assert_eq!(
            a.host_id(DEFAULT_WORKLOAD_ID),
            Some(ID_MAP_BASE + ID_MAP_SIZE + 1000)
        );
        assert_eq!(a.host_id(ID_MAP_SIZE - 1), b.host_id(0).map(|id| id - 1));
        assert_eq!(a.host_id(ID_MAP_SIZE), None);
        assert_eq!(
            b.map_line(),
            format!("0 {} 65536\n", ID_MAP_BASE + 2 * ID_MAP_SIZE)
        );
        let top = IdMap::for_slot(u8::MAX);
        assert!(top.host_id(ID_MAP_SIZE - 1).unwrap() < u32::MAX - 1);
    }
}
