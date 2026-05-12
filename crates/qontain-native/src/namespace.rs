use anyhow::Result;
use nix::sched::{CloneFlags, unshare};
use nix::unistd::{Gid, Pid, Uid, setgid, sethostname, setuid};

/// Configuration passed to the child for namespace setup.
pub struct NamespaceConfig {
    pub hostname: String,
    pub uid: u32,
    pub gid: u32,
}

/// The set of namespace flags we use.  CLONE_NEWPID is intentionally
/// included -- it takes effect on the *next* fork, which is why the
/// sandbox uses the double-fork technique.
pub fn namespace_flags() -> CloneFlags {
    CloneFlags::CLONE_NEWPID
        | CloneFlags::CLONE_NEWNET
        | CloneFlags::CLONE_NEWNS
        | CloneFlags::CLONE_NEWUTS
        | CloneFlags::CLONE_NEWIPC
        | CloneFlags::CLONE_NEWUSER
}

/// Called by the first child (after the initial fork) to enter all new
/// namespaces.  CLONE_NEWPID is included, which means the *calling*
/// process itself stays in the old PID namespace but any child it forks
/// will be PID 1 inside the new PID namespace.  That is why `sandbox.rs`
/// does a second fork after this call.
pub fn enter_namespaces(config: &NamespaceConfig) -> Result<()> {
    unshare(namespace_flags()).map_err(|e| anyhow::anyhow!("unshare failed: {}", e))?;

    sethostname(&config.hostname).map_err(|e| anyhow::anyhow!("Failed to set hostname: {}", e))?;

    tracing::info!(hostname = %config.hostname, "Namespaces entered via unshare");
    Ok(())
}

/// Drop privileges to the given uid/gid.  Called by the grandchild right
/// before `execve`.
pub fn drop_privileges(uid: u32, gid: u32) -> Result<()> {
    setgid(Gid::from_raw(gid)).map_err(|e| anyhow::anyhow!("Failed to set GID {}: {}", gid, e))?;
    setuid(Uid::from_raw(uid)).map_err(|e| anyhow::anyhow!("Failed to set UID {}: {}", uid, e))?;
    tracing::info!(uid, gid, "Dropped privileges");
    Ok(())
}

/// Write a uid mapping for the given child PID.
///
/// `container_uid` is the uid inside the namespace (usually 0 for root
/// during setup, then we drop to 1000 before exec).
/// `host_uid` is the real uid of the unprivileged user on the host.
pub fn write_uid_map(pid: Pid, container_uid: u32, host_uid: u32) -> Result<()> {
    let map = format!("{} {} 1\n", container_uid, host_uid);
    std::fs::write(format!("/proc/{}/uid_map", pid), &map)
        .map_err(|e| anyhow::anyhow!("Failed to write uid_map for PID {}: {}", pid, e))?;
    tracing::debug!(
        pid = pid.as_raw(),
        container_uid,
        host_uid,
        "uid_map written"
    );
    Ok(())
}

/// Write a gid mapping for the given child PID.  `setgroups` must be
/// denied first (kernel requirement for unprivileged user namespaces).
pub fn write_gid_map(pid: Pid, container_gid: u32, host_gid: u32) -> Result<()> {
    std::fs::write(format!("/proc/{}/setgroups", pid), "deny\n")
        .map_err(|e| anyhow::anyhow!("Failed to write setgroups for PID {}: {}", pid, e))?;
    let map = format!("{} {} 1\n", container_gid, host_gid);
    std::fs::write(format!("/proc/{}/gid_map", pid), &map)
        .map_err(|e| anyhow::anyhow!("Failed to write gid_map for PID {}: {}", pid, e))?;
    tracing::debug!(
        pid = pid.as_raw(),
        container_gid,
        host_gid,
        "gid_map written"
    );
    Ok(())
}
