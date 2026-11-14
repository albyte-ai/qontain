//! The sandbox's root filesystem.
//!
//! The image rootfs is a shared cache, so it is never the writable root.
//! Each sandbox gets an overlay with the image as its read-only lower layer
//! and a private upper layer, or, without overlayfs, the image bind-mounted
//! read-only with tmpfs for /tmp. Both are mounted nosuid,nodev.
//!
//! Mounting happens in two stages:
//!
//! 1. The sandbox's first child, still host root but already in a private
//!    mount namespace, mounts the root, /dev, /tmp and the volumes. When it
//!    then creates the user namespace, the kernel copies these mounts into
//!    the new mount namespace locked: the sandbox's root user can neither
//!    unmount them nor clear their read-only, nosuid or nodev flags.
//! 2. The sandbox's init, inside the new PID and user namespaces, mounts
//!    /proc and pivots into the root.
//!
//! Mount points are resolved one component at a time under the root with
//! O_NOFOLLOW, and mounted through /proc/self/fd, so neither an image
//! symlink nor ".." can redirect a mount (or a mkdir made as host root)
//! outside the root. Both stages run after fork, so they only use
//! async-signal-safe calls on data prepared beforehand.

use crate::child::{self, Fail, FdPath, Reporter, Stage, check};
use anyhow::{Result, anyhow, bail};
use std::ffi::{CStr, CString};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

/// Where per-sandbox writable layers live unless the caller supplies one.
/// /run is a tmpfs on most hosts, and tmpfs pages written by the agent are
/// charged to its memory cgroup.
pub const MANAGED_LAYER_ROOT: &str = "/run/qontain/layers";
/// Size of the sandbox's /tmp and /dev/shm.
pub const TMPFS_OPTIONS: &CStr = c"size=64m";
const DEV_TMPFS_OPTIONS: &CStr = c"mode=755,size=64k";
/// The tmpfs covering a host directory above the image root: directories only.
const SHADOW_TMPFS_OPTIONS: &CStr = c"mode=755,size=64k";
const DEVPTS_OPTIONS: &CStr = c"newinstance,ptmxmode=0666,mode=0620";
/// Host device nodes bind-mounted into the sandbox's /dev. Not /dev/tty:
/// that is the host's controlling terminal.
const DEV_NODES: [(&CStr, &CStr); 4] = [
    (c"null", c"/dev/null"),
    (c"zero", c"/dev/zero"),
    (c"random", c"/dev/random"),
    (c"urandom", c"/dev/urandom"),
];
const DEV_SYMLINKS: [(&CStr, &CStr); 5] = [
    (c"ptmx", c"pts/ptmx"),
    (c"fd", c"/proc/self/fd"),
    (c"stdin", c"/proc/self/fd/0"),
    (c"stdout", c"/proc/self/fd/1"),
    (c"stderr", c"/proc/self/fd/2"),
];
const ROOT_FLAGS: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV;

/// A host path bind-mounted into the sandbox.
#[derive(Debug, Clone)]
pub struct BindMount {
    pub host_path: String,
    pub container_path: String,
    pub read_only: bool,
}

/// How the sandbox root is made writable, if at all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum RootfsMode {
    /// Overlay whose upper layer lives in a directory qontain creates under
    /// [`MANAGED_LAYER_ROOT`] and deletes when the sandbox is dropped.
    #[default]
    ManagedOverlay,
    /// Overlay whose upper layer lives in `layer_dir`, which the caller
    /// creates and deletes (after dropping the sandbox). qontain creates
    /// `upper` and `work` inside it.
    Overlay { layer_dir: PathBuf },
    /// The image itself, read-only; only /tmp and writable volumes accept
    /// writes.
    ReadOnly,
    /// The root is already this sandbox's own (e.g. an overlay the caller
    /// mounted for it), so it is used as it is, writable, nosuid and nodev.
    /// Never pass a shared image here.
    Private,
}

/// The sandbox root.
#[derive(Debug, Clone)]
pub struct RootfsConfig {
    /// The image rootfs (shared, never written).
    pub image_root: PathBuf,
    pub mode: RootfsMode,
    pub mounts: Vec<BindMount>,
}

/// The components of an absolute container path, refusing "..", "." and
/// relative paths.
pub fn container_path_components(path: &str) -> Result<Vec<String>> {
    let path_ref = Path::new(path);
    if !path_ref.is_absolute() {
        bail!("container path {path:?} must be absolute");
    }
    let mut components = Vec::new();
    for component in path_ref.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => components.push(
                name.to_str()
                    .ok_or_else(|| anyhow!("container path {path:?} is not UTF-8"))?
                    .to_string(),
            ),
            _ => bail!("container path {path:?} must not contain '.' or '..'"),
        }
    }
    // Path::components drops "." silently, so check the raw text too.
    if path.split('/').any(|c| c == "." || c == "..") {
        bail!("container path {path:?} must not contain '.' or '..'");
    }
    if components.is_empty() {
        bail!("container path {path:?} cannot be the root");
    }
    Ok(components)
}

/// The per-sandbox writable layer: `upper` and `work` directories.
pub(crate) struct Layer {
    dir: PathBuf,
    managed: bool,
}

impl Layer {
    /// Create the layer directories for `mode`, or None for a read-only
    /// root or a host without overlayfs.
    pub fn prepare(name: &str, mode: &RootfsMode) -> Result<Option<Self>> {
        let (dir, managed) = match mode {
            RootfsMode::ReadOnly | RootfsMode::Private => return Ok(None),
            RootfsMode::ManagedOverlay => (Path::new(MANAGED_LAYER_ROOT).join(name), true),
            RootfsMode::Overlay { layer_dir } => (layer_dir.clone(), false),
        };
        if !overlay_supported() {
            tracing::warn!(
                name,
                "overlayfs is not available; the sandbox root is read-only, writable only in \
                 /tmp and writable volumes"
            );
            return Ok(None);
        }
        if managed {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(MANAGED_LAYER_ROOT)
                .map_err(|e| anyhow!("Failed to create {MANAGED_LAYER_ROOT}: {e}"))?;
            if dir.exists() {
                // Left by a run that died without cleaning up.
                std::fs::remove_dir_all(&dir)
                    .map_err(|e| anyhow!("Failed to remove stale layer {}: {e}", dir.display()))?;
            }
        }
        let layer = Self { dir, managed };
        for sub in [layer.upper(), layer.work()] {
            std::fs::create_dir_all(&sub)
                .map_err(|e| anyhow!("Failed to create layer directory {}: {e}", sub.display()))?;
        }
        Ok(Some(layer))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn upper(&self) -> PathBuf {
        self.dir.join("upper")
    }

    fn work(&self) -> PathBuf {
        self.dir.join("work")
    }
}

impl Drop for Layer {
    fn drop(&mut self) {
        if self.managed
            && let Err(e) = std::fs::remove_dir_all(&self.dir)
        {
            tracing::warn!(dir = %self.dir.display(), error = %e, "Failed to remove sandbox layer");
        }
    }
}

fn overlay_supported() -> bool {
    std::fs::read_to_string("/proc/filesystems")
        .map(|list| {
            list.lines()
                .any(|l| l.split_whitespace().last() == Some("overlay"))
        })
        .unwrap_or(false)
}

struct VolumePlan {
    source: CString,
    components: Vec<CString>,
    is_dir: bool,
    bind_flags: libc::c_ulong,
    remount_flags: libc::c_ulong,
}

/// Every mount of a sandbox, prepared before fork.
pub(crate) struct MountPlan {
    root: CString,
    overlay_options: Option<CString>,
    /// Without an overlay: bind the root writable rather than read-only.
    writable_root: bool,
    /// /dev, /tmp and /proc for a container; a VMM's guest gets its own.
    system_mounts: bool,
    volumes: Vec<VolumePlan>,
    proc_dir: CString,
    shadows: Vec<Shadow>,
}

/// Most host paths the payload is given access to through [`Shadow`]s.
const MAX_REACHABLE: usize = 4;

/// A host directory the workload's uid cannot search (e.g. /root, holding
/// `~/.qontain/images`, or a 0700 home holding the VMM's binary), above
/// paths the payload must reach: the image root, and for a VMM its program.
/// The workload's uid is an unprivileged host uid of its own, and the
/// namespace's capabilities do not apply to host-owned directories, so
/// neither init's pivot nor a VMM, which keeps the host tree, could reach
/// them.
struct Shadow {
    ancestor: CString,
    targets: Vec<ShadowTarget>,
}

struct ShadowTarget {
    path: CString,
    /// From the ancestor down to the path.
    components: Vec<CString>,
    is_dir: bool,
}

/// The topmost ancestor of `path` (not `/`, not `path` itself) without
/// search permission for others, and the components from it to `path`.
fn unsearchable_ancestor(path: &Path) -> Result<Option<(PathBuf, Vec<std::ffi::OsString>)>> {
    use std::os::unix::fs::PermissionsExt;
    let root = std::fs::canonicalize(path).map_err(|e| anyhow!("{}: {e}", path.display()))?;
    let mut prefix = PathBuf::from("/");
    let components: Vec<_> = root.components().skip(1).collect();
    for (i, component) in components
        .iter()
        .enumerate()
        .take(components.len().saturating_sub(1))
    {
        prefix.push(component);
        let mode = std::fs::metadata(&prefix)
            .map_err(|e| anyhow!("{}: {e}", prefix.display()))?
            .permissions()
            .mode();
        if mode & 0o001 == 0 {
            let rest = components[i + 1..]
                .iter()
                .map(|c| c.as_os_str().to_owned())
                .collect();
            return Ok(Some((prefix, rest)));
        }
    }
    Ok(None)
}

impl Shadow {
    /// Shadows covering every path in `paths` that lies under a directory
    /// others cannot search.
    fn plan(paths: &[PathBuf]) -> Result<Vec<Self>> {
        let cstring = |bytes: &[u8]| {
            CString::new(bytes).map_err(|_| anyhow!("path contains a NUL byte: {bytes:?}"))
        };
        let mut shadows: Vec<Self> = Vec::new();
        for path in paths {
            let Some((ancestor, components)) = unsearchable_ancestor(path)? else {
                continue;
            };
            let target = ShadowTarget {
                path: cstring(
                    ancestor
                        .join(components.iter().collect::<PathBuf>())
                        .as_os_str()
                        .as_bytes(),
                )?,
                components: components
                    .iter()
                    .map(|c| cstring(c.as_bytes()))
                    .collect::<Result<_>>()?,
                is_dir: path.is_dir(),
            };
            let ancestor = cstring(ancestor.as_os_str().as_bytes())?;
            match shadows.iter_mut().find(|s| s.ancestor == ancestor) {
                Some(shadow) => shadow.targets.push(target),
                None => shadows.push(Self {
                    ancestor,
                    targets: vec![target],
                }),
            }
        }
        if shadows.iter().map(|s| s.targets.len()).sum::<usize>() > MAX_REACHABLE {
            bail!("too many sandbox paths under directories the workload cannot search");
        }
        Ok(shadows)
    }

    /// Cover the ancestor with a tmpfs holding only the paths down to the
    /// targets, and bind each target (a directory with its submounts) back
    /// there: the targets keep their paths, and the rest of the ancestor,
    /// such as the user's credentials beside `~/.qontain`, is hidden from
    /// the sandbox. Runs as host root in the sandbox's private mount
    /// namespace, after the root and its submounts are in place.
    /// Async-signal-safe.
    fn mount(&self) -> Result<(), Fail> {
        let stage = Stage::HideHostAncestor;
        // Opened before the tmpfs covers them.
        let mut sources: [Option<OwnedFd>; MAX_REACHABLE] = Default::default();
        for (source, target) in sources.iter_mut().zip(&self.targets) {
            let fd = check(
                unsafe { libc::open(target.path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) },
                stage,
            )?;
            *source = Some(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        let ancestor = open_dir(libc::AT_FDCWD, &self.ancestor, stage)?;
        mount_at(
            c"tmpfs",
            &ancestor,
            c"tmpfs",
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            SHADOW_TMPFS_OPTIONS,
            stage,
        )?;
        // Re-open: the old fd still refers to the directory under the tmpfs.
        let ancestor = open_dir(libc::AT_FDCWD, &self.ancestor, stage)?;
        for (source, target) in sources.iter().zip(&self.targets) {
            let Some(source) = source else { break };
            let point = open_in_root(&ancestor, &target.components, target.is_dir)
                .map_err(|Fail(_, e)| Fail(stage, e))?;
            let (from, to) = (
                FdPath::new(source.as_raw_fd()),
                FdPath::new(point.as_raw_fd()),
            );
            check(
                unsafe {
                    libc::mount(
                        from.as_ptr(),
                        to.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND | libc::MS_REC,
                        std::ptr::null(),
                    )
                },
                stage,
            )?;
        }
        Ok(())
    }
}

impl MountPlan {
    /// `shadowed` are the host paths the payload must reach by their host
    /// path from beneath directories it cannot search (see [`Shadow`]).
    pub fn new(
        image_root: &Path,
        layer: Option<&Layer>,
        writable_root: bool,
        mounts: &[BindMount],
        system_mounts: bool,
        shadowed: &[PathBuf],
    ) -> Result<Self> {
        if !image_root.is_dir() {
            bail!(
                "Root filesystem path does not exist: {}",
                image_root.display()
            );
        }
        let cstring = |p: &Path| {
            CString::new(p.as_os_str().as_bytes())
                .map_err(|_| anyhow!("path contains a NUL byte: {}", p.display()))
        };
        let overlay_options = layer
            .map(|layer| {
                let (lower, upper, work) = (image_root, layer.upper(), layer.work());
                for path in [lower, &upper, &work] {
                    let text = path.as_os_str().as_bytes();
                    if text.iter().any(|b| matches!(b, b',' | b':' | b'\\')) {
                        bail!(
                            "overlay paths cannot contain ',', ':' or '\\': {}",
                            path.display()
                        );
                    }
                }
                cstring(Path::new(&format!(
                    "lowerdir={},upperdir={},workdir={}",
                    lower.display(),
                    upper.display(),
                    work.display()
                )))
            })
            .transpose()?;
        let volumes = mounts
            .iter()
            .map(|bind| {
                let source = Path::new(&bind.host_path);
                let meta = std::fs::metadata(source)
                    .map_err(|e| anyhow!("volume source {}: {e}", bind.host_path))?;
                let components = container_path_components(&bind.container_path)?
                    .into_iter()
                    .map(|c| CString::new(c).map_err(|_| anyhow!("NUL in {}", bind.container_path)))
                    .collect::<Result<_>>()?;
                let read_only = if bind.read_only { libc::MS_RDONLY } else { 0 };
                Ok(VolumePlan {
                    source: cstring(source)?,
                    components,
                    is_dir: meta.is_dir(),
                    bind_flags: volume_bind_flags(bind.read_only),
                    remount_flags: libc::MS_BIND
                        | libc::MS_REMOUNT
                        | ROOT_FLAGS
                        | read_only
                        | inherited_flags(source),
                })
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            root: cstring(image_root)?,
            overlay_options,
            writable_root,
            system_mounts,
            volumes,
            proc_dir: cstring(&image_root.join("proc"))?,
            shadows: Shadow::plan(shadowed)?,
        })
    }

    /// Stage 1, as host root in a fresh private mount namespace.
    pub fn mount_host_side(&self, reporter: &Reporter) -> Result<(), Fail> {
        self.mount_root(reporter)?;
        let root = open_dir(libc::AT_FDCWD, &self.root, Stage::OpenRoot)?;
        if self.system_mounts {
            mount_dev(&root)?;
            let tmp = open_in_root(&root, &[c"tmp"], true)?;
            mount_at(
                c"tmpfs",
                &tmp,
                c"tmpfs",
                ROOT_FLAGS,
                TMPFS_OPTIONS,
                Stage::MountTmp,
            )?;
            open_in_root(&root, &[c"proc"], true)?;
        }
        for volume in &self.volumes {
            let components = &volume.components;
            let target = open_in_root(&root, components, volume.is_dir)?;
            let target_path = FdPath::new(target.as_raw_fd());
            check(
                unsafe {
                    libc::mount(
                        volume.source.as_ptr(),
                        target_path.as_ptr(),
                        std::ptr::null(),
                        volume.bind_flags,
                        std::ptr::null(),
                    )
                },
                Stage::BindVolume,
            )?;
            // A bind mount ignores flags until remounted. `target` still
            // refers to the directory under the new mount, so re-resolve
            // the path to reach the mount itself.
            drop(target);
            let mounted = open_in_root(&root, components, volume.is_dir)
                .map_err(|Fail(_, e)| Fail(Stage::RemountVolume, e))?;
            let mounted_path = FdPath::new(mounted.as_raw_fd());
            check(
                unsafe {
                    libc::mount(
                        std::ptr::null(),
                        mounted_path.as_ptr(),
                        std::ptr::null(),
                        volume.remount_flags,
                        std::ptr::null(),
                    )
                },
                Stage::RemountVolume,
            )?;
        }
        for shadow in &self.shadows {
            shadow.mount()?;
        }
        Ok(())
    }

    fn mount_root(&self, reporter: &Reporter) -> Result<(), Fail> {
        if let Some(options) = &self.overlay_options {
            let mounted = unsafe {
                libc::mount(
                    c"overlay".as_ptr(),
                    self.root.as_ptr(),
                    c"overlay".as_ptr(),
                    ROOT_FLAGS,
                    options.as_ptr().cast(),
                )
            };
            if mounted == 0 {
                return Ok(());
            }
            // e.g. an upper layer on a filesystem overlayfs rejects.
            reporter.warn(Fail::last(Stage::MountOverlay));
        }
        let root = self.root.as_ptr();
        check(
            unsafe {
                libc::mount(
                    root,
                    root,
                    std::ptr::null(),
                    libc::MS_BIND | libc::MS_REC,
                    std::ptr::null(),
                )
            },
            Stage::BindRoot,
        )?;
        let read_only = if self.writable_root {
            0
        } else {
            libc::MS_RDONLY
        };
        check(
            unsafe {
                libc::mount(
                    std::ptr::null(),
                    root,
                    std::ptr::null(),
                    libc::MS_BIND | libc::MS_REMOUNT | read_only | ROOT_FLAGS,
                    std::ptr::null(),
                )
            },
            Stage::RemountRootReadOnly,
        )?;
        Ok(())
    }

    /// Stage 2, as the sandbox's root in its own namespaces: mount /proc and
    /// make the root `/`, detaching the host's tree.
    pub fn enter_root(&self) -> Result<(), Fail> {
        pivot_into(&self.root, &self.proc_dir)
    }
}

/// Mount /proc at `proc_dir` and make `root` the process's `/`, detaching
/// the host's tree. Runs in the sandbox's own namespaces. Async-signal-safe.
pub(crate) fn pivot_into(root_dir: &CStr, proc_dir: &CStr) -> Result<(), Fail> {
    // Copied into this user namespace's mount namespace, the root mount
    // is MNT_LOCKED, and pivot_root refuses a locked new root. A
    // recursive bind of it is not locked itself, while it keeps the
    // locked read-only/nosuid/nodev flags and its submounts (volumes,
    // /dev, /tmp) stay locked.
    let root = root_dir.as_ptr();
    check(
        unsafe {
            libc::mount(
                root,
                root,
                std::ptr::null(),
                libc::MS_BIND | libc::MS_REC,
                std::ptr::null(),
            )
        },
        Stage::BindRoot,
    )?;
    check(
        unsafe {
            libc::mount(
                c"proc".as_ptr(),
                proc_dir.as_ptr(),
                c"proc".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                std::ptr::null(),
            )
        },
        Stage::MountProc,
    )?;
    unsafe {
        check(libc::chdir(root_dir.as_ptr()), Stage::PivotRoot)?;
        // pivot_root(".", ".") stacks the old root on the new one, so no
        // directory for it is needed in a possibly read-only root.
        check(
            libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()) as libc::c_int,
            Stage::PivotRoot,
        )?;
        check(
            libc::umount2(c".".as_ptr(), libc::MNT_DETACH),
            Stage::DetachOldRoot,
        )?;
        check(libc::chdir(c"/".as_ptr()), Stage::PivotRoot)?;
    }
    Ok(())
}

/// Make every mount in the current mount namespace private, so mounts made
/// afterwards never propagate back to the host.
pub(crate) fn make_mounts_private() -> Result<(), Fail> {
    check(
        unsafe {
            libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            )
        },
        Stage::PrivateMounts,
    )
    .map(|_| ())
}

pub(crate) fn open_dir(dirfd: RawFd, name: &CStr, stage: Stage) -> Result<OwnedFd, Fail> {
    let fd = check(
        unsafe {
            libc::openat(
                dirfd,
                name.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        },
        stage,
    )?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Open `components` under `root` as an O_PATH fd, creating missing
/// directories (and, when `is_dir` is false, a missing final file), without
/// following any symlink. A symlink anywhere fails with ENOTDIR or ELOOP.
/// Async-signal-safe.
pub(crate) fn open_in_root<C: AsRef<CStr>>(
    root: &OwnedFd,
    components: &[C],
    is_dir: bool,
) -> Result<OwnedFd, Fail> {
    let stage = Stage::MountPoint;
    let mut current: Option<OwnedFd> = None;
    for (i, name) in components.iter().enumerate() {
        let name = name.as_ref();
        let parent = current.as_ref().unwrap_or(root).as_raw_fd();
        let last = i + 1 == components.len();
        let next = if !last || is_dir {
            match open_dir(parent, name, stage) {
                Err(Fail(_, libc::ENOENT)) => {
                    if unsafe { libc::mkdirat(parent, name.as_ptr(), 0o755) } != 0
                        && child::errno() != libc::EEXIST
                    {
                        return Err(Fail::last(stage));
                    }
                    open_dir(parent, name, stage)?
                }
                other => other?,
            }
        } else {
            let flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            let mut fd = unsafe { libc::openat(parent, name.as_ptr(), flags) };
            if fd < 0 && child::errno() == libc::ENOENT {
                let created = unsafe {
                    libc::openat(
                        parent,
                        name.as_ptr(),
                        libc::O_CREAT
                            | libc::O_EXCL
                            | libc::O_WRONLY
                            | libc::O_NOFOLLOW
                            | libc::O_CLOEXEC,
                        0o644,
                    )
                };
                check(created, stage)?;
                unsafe { libc::close(created) };
                fd = unsafe { libc::openat(parent, name.as_ptr(), flags) };
            }
            let fd = unsafe { OwnedFd::from_raw_fd(check(fd, stage)?) };
            // O_PATH|O_NOFOLLOW opens a symlink itself rather than failing.
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            check(unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) }, stage)?;
            if stat.st_mode & libc::S_IFMT == libc::S_IFLNK {
                return Err(Fail(stage, libc::ELOOP));
            }
            fd
        };
        current = Some(next);
    }
    current.ok_or(Fail(stage, libc::EINVAL))
}

pub(crate) fn mount_at(
    source: &CStr,
    target: &OwnedFd,
    fstype: &CStr,
    flags: libc::c_ulong,
    options: &CStr,
    stage: Stage,
) -> Result<(), Fail> {
    let path = FdPath::new(target.as_raw_fd());
    check(
        unsafe {
            libc::mount(
                source.as_ptr(),
                path.as_ptr(),
                fstype.as_ptr(),
                flags,
                options.as_ptr().cast(),
            )
        },
        stage,
    )
    .map(|_| ())
}

/// A tmpfs /dev with the harmless host device nodes, a private devpts,
/// /dev/shm and the standard symlinks. mknod would not work inside the user
/// namespace later, so nodes are bind mounts of the host's.
fn mount_dev(root: &OwnedFd) -> Result<(), Fail> {
    let dev_mountpoint = open_in_root(root, &[c"dev"], true)?;
    mount_at(
        c"tmpfs",
        &dev_mountpoint,
        c"tmpfs",
        libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_STRICTATIME,
        DEV_TMPFS_OPTIONS,
        Stage::MountDev,
    )?;
    // Re-open: the old fd still refers to the directory under the tmpfs.
    let dev = open_dir(root.as_raw_fd(), c"dev", Stage::MountDev)?;
    for (name, host) in DEV_NODES {
        let node =
            open_in_root(&dev, &[name], false).map_err(|Fail(_, e)| Fail(Stage::DevNode, e))?;
        let path = FdPath::new(node.as_raw_fd());
        check(
            unsafe {
                libc::mount(
                    host.as_ptr(),
                    path.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                )
            },
            Stage::DevNode,
        )?;
    }
    let pts = open_in_root(&dev, &[c"pts"], true)?;
    mount_at(
        c"devpts",
        &pts,
        c"devpts",
        libc::MS_NOSUID | libc::MS_NOEXEC,
        DEVPTS_OPTIONS,
        Stage::MountDevPts,
    )?;
    let shm = open_in_root(&dev, &[c"shm"], true)?;
    mount_at(
        c"tmpfs",
        &shm,
        c"tmpfs",
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        TMPFS_OPTIONS,
        Stage::MountShm,
    )?;
    for (name, target) in DEV_SYMLINKS {
        check(
            unsafe { libc::symlinkat(target.as_ptr(), dev.as_raw_fd(), name.as_ptr()) },
            Stage::DevSymlink,
        )?;
    }
    Ok(())
}

/// A read-only volume is not recursive: a submount beneath it would keep
/// its own, possibly writable, flags.
fn volume_bind_flags(read_only: bool) -> libc::c_ulong {
    if read_only {
        libc::MS_BIND
    } else {
        libc::MS_BIND | libc::MS_REC
    }
}

/// Flags of the filesystem at `path` that a remount of a bind of it keeps.
pub(crate) fn inherited_flags(path: &Path) -> libc::c_ulong {
    use nix::sys::statvfs::{FsFlags, statvfs};
    let Ok(stat) = statvfs(path) else {
        return 0;
    };
    let flags = stat.flags();
    [
        (FsFlags::ST_NOEXEC, libc::MS_NOEXEC),
        (FsFlags::ST_NOATIME, libc::MS_NOATIME),
        (FsFlags::ST_NODIRATIME, libc::MS_NODIRATIME),
        (FsFlags::ST_RELATIME, libc::MS_RELATIME),
    ]
    .into_iter()
    .filter(|(st, _)| flags.contains(*st))
    .fold(0, |acc, (_, ms)| acc | ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("qontain-fs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn open_root(dir: &Path) -> OwnedFd {
        let path = CString::new(dir.as_os_str().as_bytes()).unwrap();
        open_dir(libc::AT_FDCWD, &path, Stage::OpenRoot).unwrap()
    }

    #[test]
    fn the_topmost_directory_others_cannot_search_is_found_above_the_root() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::fs::canonicalize(temp_root("ancestor")).unwrap();
        let root = dir.join("home/.qontain/images/x/rootfs");
        std::fs::create_dir_all(&root).unwrap();
        let program = dir.join("home/bin/vmm");
        std::fs::create_dir_all(program.parent().unwrap()).unwrap();
        std::fs::write(&program, "").unwrap();
        let mode = |p: &Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap()
        };
        assert!(unsearchable_ancestor(&root).unwrap().is_none());
        // The root itself is not an ancestor: its own mode travels with it.
        mode(&root, 0o700);
        assert!(unsearchable_ancestor(&root).unwrap().is_none());
        mode(&dir.join("home/.qontain"), 0o700);
        mode(&dir.join("home"), 0o550);
        let (ancestor, rest) = unsearchable_ancestor(&root).unwrap().unwrap();
        assert_eq!(ancestor, dir.join("home"));
        assert_eq!(rest, [".qontain", "images", "x", "rootfs"]);
        // Paths under one such directory share its shadow.
        let shadows = Shadow::plan(&[root.clone(), program, dir.join("home")]).unwrap();
        assert_eq!(shadows.len(), 1);
        let targets: Vec<_> = shadows[0].targets.iter().map(|t| t.is_dir).collect();
        assert_eq!(targets, [true, false]);
        for d in ["home", "home/.qontain"] {
            mode(&dir.join(d), 0o755);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn container_paths_must_be_absolute_and_plain() {
        assert_eq!(container_path_components("/data/x").unwrap(), ["data", "x"]);
        assert_eq!(
            container_path_components("/data//x/").unwrap(),
            ["data", "x"]
        );
        for bad in ["data", "/", "/a/../etc", "/a/./b", "/..", ""] {
            assert!(container_path_components(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn mount_points_are_created_inside_the_root() {
        let dir = temp_root("create");
        let root = open_root(&dir);
        open_in_root(&root, &[c"a", c"b"], true).unwrap();
        open_in_root(&root, &[c"a", c"file"], false).unwrap();
        assert!(dir.join("a/b").is_dir());
        assert!(dir.join("a/file").is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn symlinks_in_the_image_never_redirect_a_mount_point() {
        let dir = temp_root("symlink");
        let outside = temp_root("outside");
        std::os::unix::fs::symlink(&outside, dir.join("evil")).unwrap();
        std::os::unix::fs::symlink(outside.join("f"), dir.join("evil-file")).unwrap();
        std::fs::write(outside.join("f"), "").unwrap();
        let root = open_root(&dir);

        let err = open_in_root(&root, &[c"evil", c"created"], true).unwrap_err();
        assert_eq!(err, Fail(Stage::MountPoint, libc::ENOTDIR));
        assert!(open_in_root(&root, &[c"evil"], true).is_err());
        assert_eq!(
            open_in_root(&root, &[c"evil-file"], false).unwrap_err(),
            Fail(Stage::MountPoint, libc::ELOOP)
        );
        assert!(
            !outside.join("created").exists(),
            "followed the image symlink"
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn volumes_with_dot_dot_are_rejected_before_fork() {
        let dir = temp_root("plan");
        let mounts = [BindMount {
            host_path: dir.display().to_string(),
            container_path: "/data/../../etc".into(),
            read_only: false,
        }];
        assert!(MountPlan::new(&dir, None, false, &mounts, true, &[]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_only_volumes_do_not_bring_their_submounts() {
        let dir = temp_root("recursive");
        let volume = |read_only| BindMount {
            host_path: dir.display().to_string(),
            container_path: "/data".into(),
            read_only,
        };
        let plan =
            MountPlan::new(&dir, None, false, &[volume(true), volume(false)], true, &[]).unwrap();
        assert_eq!(plan.volumes[0].bind_flags & libc::MS_REC, 0);
        assert_ne!(plan.volumes[0].remount_flags & libc::MS_RDONLY, 0);
        assert_ne!(plan.volumes[1].bind_flags & libc::MS_REC, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_read_only_root_has_no_layer() {
        assert!(
            Layer::prepare("x", &RootfsMode::ReadOnly)
                .unwrap()
                .is_none()
        );
    }
}
