use anyhow::Result;
use nix::mount::{MsFlags, mount};
use nix::sys::stat::Mode;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

pub struct RootfsConfig {
    pub root_path: String,
    pub read_only_root: bool,
    pub mounts: Vec<BindMount>,
}

pub struct BindMount {
    pub host_path: String,
    pub container_path: String,
    pub read_only: bool,
}

/// Set up the container root filesystem.
///
/// This must be called from inside the new mount namespace (after
/// `unshare(CLONE_NEWNS)`) so that mount changes are invisible to the host.
///
/// Steps:
///  1. Make the mount tree private so nothing propagates back.
///  2. Bind-mount the rootfs onto itself (pivot_root requirement).
///  3. Mount /proc, /tmp, a minimal /dev, and /dev/pts.
///  4. Apply bind mounts (volumes).
///  5. pivot_root into the new rootfs and unmount the old root.
pub fn setup_rootfs(config: &RootfsConfig) -> Result<()> {
    let root = Path::new(&config.root_path);
    if !root.exists() {
        anyhow::bail!("Root filesystem path does not exist: {}", config.root_path);
    }

    // 1. Private mount propagation
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )
    .map_err(|e| anyhow::anyhow!("Failed to make mount private: {}", e))?;

    // 2. Bind-mount rootfs to itself (required by pivot_root)
    mount(
        Some(config.root_path.as_str()),
        config.root_path.as_str(),
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REC,
        None::<&str>,
    )
    .map_err(|e| anyhow::anyhow!("Failed to bind mount rootfs: {}", e))?;

    // 3a. Mount /proc
    let proc_path = root.join("proc");
    fs::create_dir_all(&proc_path)?;
    mount(
        Some("proc"),
        &proc_path,
        Some("proc"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        None::<&str>,
    )
    .map_err(|e| anyhow::anyhow!("Failed to mount /proc: {}", e))?;

    // 3b. Mount /tmp as tmpfs
    let tmp_path = root.join("tmp");
    fs::create_dir_all(&tmp_path)?;
    mount(
        Some("tmpfs"),
        &tmp_path,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        Some("size=64m"),
    )
    .map_err(|e| anyhow::anyhow!("Failed to mount /tmp: {}", e))?;

    // 3c. Minimal /dev with only the devices a container needs
    setup_minimal_dev(root)?;

    // 4. Apply bind mounts (volumes)
    for bind in &config.mounts {
        let target = root.join(bind.container_path.trim_start_matches('/'));
        fs::create_dir_all(&target)?;

        mount(
            Some(bind.host_path.as_str()),
            &target,
            None::<&str>,
            MsFlags::MS_BIND | MsFlags::MS_REC,
            None::<&str>,
        )
        .map_err(|e| {
            anyhow::anyhow!(
                "Failed to bind mount {} -> {:?}: {}",
                bind.host_path,
                target,
                e
            )
        })?;

        // If read-only, remount with MS_RDONLY (bind mounts ignore rdonly on
        // the first mount call -- you must remount).
        if bind.read_only {
            mount(
                None::<&str>,
                &target,
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REC | MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY,
                None::<&str>,
            )
            .map_err(|e| anyhow::anyhow!("Failed to remount {:?} read-only: {}", target, e))?;
        }
    }

    // 5. pivot_root
    let old_root = root.join(".old_root");
    fs::create_dir_all(&old_root)?;

    nix::unistd::pivot_root(root, &old_root)
        .map_err(|e| anyhow::anyhow!("Failed to pivot_root: {}", e))?;

    std::env::set_current_dir("/")?;

    nix::mount::umount2("/.old_root", nix::mount::MntFlags::MNT_DETACH)
        .map_err(|e| anyhow::anyhow!("Failed to unmount old root: {}", e))?;
    fs::remove_dir("/.old_root")?;

    tracing::info!(root = %config.root_path, "Rootfs set up with pivot_root");
    Ok(())
}

/// Create a minimal /dev with tmpfs and only the device nodes a container
/// needs: null, zero, random, urandom, tty, and the standard symlinks
/// (stdin, stdout, stderr, fd).
fn setup_minimal_dev(root: &Path) -> Result<()> {
    let dev_path = root.join("dev");
    fs::create_dir_all(&dev_path)?;

    // Mount tmpfs on /dev
    mount(
        Some("tmpfs"),
        &dev_path,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_STRICTATIME,
        Some("mode=755,size=65536k"),
    )
    .map_err(|e| anyhow::anyhow!("Failed to mount tmpfs on /dev: {}", e))?;

    // Create device nodes
    // (major, minor, name)
    let devices: &[(u32, u32, &str)] = &[
        (1, 3, "null"),
        (1, 5, "zero"),
        (1, 8, "random"),
        (1, 9, "urandom"),
        (5, 0, "tty"),
    ];

    for &(major, minor, name) in devices {
        let path = dev_path.join(name);
        let dev = nix::sys::stat::makedev(major as u64, minor as u64);
        nix::sys::stat::mknod(
            &path,
            nix::sys::stat::SFlag::S_IFCHR,
            Mode::from_bits_truncate(0o666),
            dev,
        )
        .map_err(|e| anyhow::anyhow!("Failed to mknod /dev/{}: {}", name, e))?;
    }

    // /dev/pts for pseudo-terminals
    let pts_path = dev_path.join("pts");
    fs::create_dir_all(&pts_path)?;
    mount(
        Some("devpts"),
        &pts_path,
        Some("devpts"),
        MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
        Some("newinstance,ptmxmode=0666,mode=0620"),
    )
    .map_err(|e| anyhow::anyhow!("Failed to mount /dev/pts: {}", e))?;

    // Symlink ptmx -> pts/ptmx
    let ptmx_link = dev_path.join("ptmx");
    symlink("pts/ptmx", &ptmx_link)
        .map_err(|e| anyhow::anyhow!("Failed to symlink /dev/ptmx: {}", e))?;

    // /dev/shm as tmpfs
    let shm_path = dev_path.join("shm");
    fs::create_dir_all(&shm_path)?;
    mount(
        Some("tmpfs"),
        &shm_path,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        Some("size=64m"),
    )
    .map_err(|e| anyhow::anyhow!("Failed to mount /dev/shm: {}", e))?;

    // Standard fd symlinks
    symlink("/proc/self/fd", dev_path.join("fd"))
        .map_err(|e| anyhow::anyhow!("Failed to symlink /dev/fd: {}", e))?;
    symlink("/proc/self/fd/0", dev_path.join("stdin"))
        .map_err(|e| anyhow::anyhow!("Failed to symlink /dev/stdin: {}", e))?;
    symlink("/proc/self/fd/1", dev_path.join("stdout"))
        .map_err(|e| anyhow::anyhow!("Failed to symlink /dev/stdout: {}", e))?;
    symlink("/proc/self/fd/2", dev_path.join("stderr"))
        .map_err(|e| anyhow::anyhow!("Failed to symlink /dev/stderr: {}", e))?;

    tracing::info!("Minimal /dev populated");
    Ok(())
}
