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
use std::ffi::{CStr, CString, OsString};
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
/// Flags of the pseudo-filesystems a sandbox gets: no set-uid programs,
/// devices or programs at all.
const PSEUDO_FS_FLAGS: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
/// The managed layer directory is root's alone.
const LAYER_DIR_MODE: u32 = 0o700;
/// Modes of the mount points created in a root that lacks them.
const MOUNT_POINT_DIR_MODE: libc::mode_t = 0o755;
const MOUNT_POINT_FILE_MODE: libc::mode_t = 0o644;
/// Bytes that separate overlayfs options and their paths.
const OVERLAY_SEPARATORS: &[u8] = b",:\\";
/// Where the kernel lists the filesystem types it supports.
const PROC_FILESYSTEMS: &str = "/proc/filesystems";
/// Most host paths the payload is given access to through [`Shadow`]s.
const MAX_REACHABLE: usize = 4;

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
    // Path::components drops "." silently, so check the raw text.
    if path.split('/').any(|c| c == "." || c == "..") {
        bail!("container path {path:?} must not contain '.' or '..'");
    }
    let components: Vec<String> = path_ref
        .components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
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
        Self::prepare_in(Path::new(MANAGED_LAYER_ROOT), name, mode)
    }

    /// [`Self::prepare`], with managed layers under `managed_root`.
    fn prepare_in(managed_root: &Path, name: &str, mode: &RootfsMode) -> Result<Option<Self>> {
        let (dir, managed) = match mode {
            RootfsMode::ReadOnly | RootfsMode::Private => return Ok(None),
            RootfsMode::ManagedOverlay => (managed_root.join(name), true),
            RootfsMode::Overlay { layer_dir } => (layer_dir.clone(), false),
        };
        if !overlay_supported(Path::new(PROC_FILESYSTEMS)) {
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
                .mode(LAYER_DIR_MODE)
                .create(managed_root)
                .map_err(|e| anyhow!("Failed to create {}: {e}", managed_root.display()))?;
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

    /// The directory holding `upper` and `work`.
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

/// Whether the kernel's filesystem list at `proc_filesystems` (a
/// /proc/filesystems) has overlayfs; false if it cannot be read.
fn overlay_supported(proc_filesystems: &Path) -> bool {
    std::fs::read_to_string(proc_filesystems)
        .map(|list| {
            list.lines()
                .any(|l| l.split_whitespace().last() == Some("overlay"))
        })
        .unwrap_or(false)
}

/// The overlayfs options for `lower` beneath `layer`, built from the paths'
/// bytes, which overlayfs takes as they are.
fn overlay_options(lower: &Path, layer: &Layer) -> Result<CString> {
    let (upper, work) = (layer.upper(), layer.work());
    let mut options = Vec::new();
    for (key, path) in [
        ("lowerdir=", lower),
        (",upperdir=", upper.as_path()),
        (",workdir=", work.as_path()),
    ] {
        let text = path.as_os_str().as_bytes();
        if text.iter().any(|b| OVERLAY_SEPARATORS.contains(b)) {
            bail!(
                "overlay paths cannot contain ',', ':' or '\\': {}",
                path.display()
            );
        }
        options.extend_from_slice(key.as_bytes());
        options.extend_from_slice(text);
    }
    CString::new(options).map_err(|_| anyhow!("overlay paths contain a NUL byte"))
}

fn cstring(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| anyhow!("path contains a NUL byte: {}", path.display()))
}

struct VolumePlan {
    source: CString,
    components: Vec<CString>,
    is_dir: bool,
    bind_flags: libc::c_ulong,
    remount_flags: libc::c_ulong,
}

impl VolumePlan {
    fn new(bind: &BindMount) -> Result<Self> {
        let source = Path::new(&bind.host_path);
        let meta = std::fs::metadata(source)
            .map_err(|e| anyhow!("volume source {}: {e}", bind.host_path))?;
        let components = container_path_components(&bind.container_path)?
            .into_iter()
            .map(|c| CString::new(c).map_err(|_| anyhow!("NUL in {}", bind.container_path)))
            .collect::<Result<_>>()?;
        let read_only = if bind.read_only { libc::MS_RDONLY } else { 0 };
        Ok(Self {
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
    }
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
fn unsearchable_ancestor(path: &Path) -> Result<Option<(PathBuf, Vec<OsString>)>> {
    use std::os::unix::fs::PermissionsExt;
    const SEARCH_BY_OTHERS: u32 = 0o001;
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
        if mode & SEARCH_BY_OTHERS == 0 {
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
        let mut shadows: Vec<Self> = Vec::new();
        for path in paths {
            let Some((ancestor, components)) = unsearchable_ancestor(path)? else {
                continue;
            };
            let target = ShadowTarget {
                path: cstring(&ancestor.join(components.iter().collect::<PathBuf>()))?,
                components: components
                    .iter()
                    .map(|c| cstring(Path::new(c)))
                    .collect::<Result<_>>()?,
                is_dir: path.is_dir(),
            };
            let ancestor = cstring(&ancestor)?;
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
            // SAFETY: the path is NUL-terminated.
            let fd = check(
                unsafe { libc::open(target.path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) },
                stage,
            )?;
            // SAFETY: open returned a descriptor nothing else owns.
            *source = Some(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        let ancestor = open_dir(libc::AT_FDCWD, &self.ancestor, stage)?;
        mount_at(
            c"tmpfs",
            &ancestor,
            c"tmpfs",
            PSEUDO_FS_FLAGS,
            SHADOW_TMPFS_OPTIONS,
            stage,
        )?;
        // Re-open: the old fd still refers to the directory under the tmpfs.
        let ancestor = open_dir(libc::AT_FDCWD, &self.ancestor, stage)?;
        for (source, target) in sources.iter().zip(&self.targets) {
            let Some(source) = source else { break };
            let point = open_in_root(&ancestor, &target.components, target.is_dir)
                .map_err(|Fail(_, e)| Fail(stage, e))?;
            mount(
                Some(FdPath::new(source.as_raw_fd()).as_c_str()),
                FdPath::new(point.as_raw_fd()).as_c_str(),
                None,
                libc::MS_BIND | libc::MS_REC,
                None,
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
        Ok(Self {
            root: cstring(image_root)?,
            overlay_options: layer
                .map(|layer| overlay_options(image_root, layer))
                .transpose()?,
            writable_root,
            system_mounts,
            volumes: mounts.iter().map(VolumePlan::new).collect::<Result<_>>()?,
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
            mount_volume(&root, volume)?;
        }
        for shadow in &self.shadows {
            shadow.mount()?;
        }
        Ok(())
    }

    fn mount_root(&self, reporter: &Reporter) -> Result<(), Fail> {
        if let Some(options) = &self.overlay_options {
            let mounted = mount(
                Some(c"overlay"),
                &self.root,
                Some(c"overlay"),
                ROOT_FLAGS,
                Some(options),
                Stage::MountOverlay,
            );
            match mounted {
                Ok(()) => return Ok(()),
                // e.g. an upper layer on a filesystem overlayfs rejects.
                Err(fail) => reporter.warn(fail),
            }
        }
        mount(
            Some(&self.root),
            &self.root,
            None,
            libc::MS_BIND | libc::MS_REC,
            None,
            Stage::BindRoot,
        )?;
        let read_only = if self.writable_root {
            0
        } else {
            libc::MS_RDONLY
        };
        mount(
            None,
            &self.root,
            None,
            libc::MS_BIND | libc::MS_REMOUNT | read_only | ROOT_FLAGS,
            None,
            Stage::RemountRootReadOnly,
        )
    }

    /// Stage 2, as the sandbox's root in its own namespaces: mount /proc and
    /// make the root `/`, detaching the host's tree.
    pub fn enter_root(&self) -> Result<(), Fail> {
        pivot_into(&self.root, &self.proc_dir)
    }
}

fn mount_volume(root: &OwnedFd, volume: &VolumePlan) -> Result<(), Fail> {
    let target = open_in_root(root, &volume.components, volume.is_dir)?;
    mount(
        Some(&volume.source),
        FdPath::new(target.as_raw_fd()).as_c_str(),
        None,
        volume.bind_flags,
        None,
        Stage::BindVolume,
    )?;
    // A bind mount ignores flags until remounted. `target` still refers to
    // the directory under the new mount, so re-resolve the path to reach
    // the mount itself.
    drop(target);
    let mounted = open_in_root(root, &volume.components, volume.is_dir)
        .map_err(|Fail(_, e)| Fail(Stage::RemountVolume, e))?;
    mount(
        None,
        FdPath::new(mounted.as_raw_fd()).as_c_str(),
        None,
        volume.remount_flags,
        None,
        Stage::RemountVolume,
    )
}

/// mount(2), failing as `stage`. Async-signal-safe.
pub(crate) fn mount(
    source: Option<&CStr>,
    target: &CStr,
    fstype: Option<&CStr>,
    flags: libc::c_ulong,
    data: Option<&CStr>,
    stage: Stage,
) -> Result<(), Fail> {
    let pointer = |s: Option<&CStr>| s.map_or(std::ptr::null(), CStr::as_ptr);
    // SAFETY: every pointer is null or a NUL-terminated string that
    // outlives the call.
    let ret = unsafe {
        libc::mount(
            pointer(source),
            target.as_ptr(),
            pointer(fstype),
            flags,
            pointer(data).cast(),
        )
    };
    check(ret, stage).map(|_| ())
}

/// Mount /proc at `proc_dir` and make `root` the process's `/`, detaching
/// the host's tree. Runs in the sandbox's own namespaces. Async-signal-safe.
pub(crate) fn pivot_into(root_dir: &CStr, proc_dir: &CStr) -> Result<(), Fail> {
    // Copied into this user namespace's mount namespace, the root mount
    // is MNT_LOCKED, and pivot_root refuses a locked new root. A
    // recursive bind of it is not locked itself, while it keeps the
    // locked read-only/nosuid/nodev flags and its submounts (volumes,
    // /dev, /tmp) stay locked.
    mount(
        Some(root_dir),
        root_dir,
        None,
        libc::MS_BIND | libc::MS_REC,
        None,
        Stage::BindRoot,
    )?;
    mount(
        Some(c"proc"),
        proc_dir,
        Some(c"proc"),
        PSEUDO_FS_FLAGS,
        None,
        Stage::MountProc,
    )?;
    // SAFETY: every argument is a NUL-terminated string.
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
    mount(
        None,
        c"/",
        None,
        libc::MS_REC | libc::MS_PRIVATE,
        None,
        Stage::PrivateMounts,
    )
}

/// An O_PATH descriptor of the directory `name` under `dirfd`, refusing a
/// symlink. Async-signal-safe.
pub(crate) fn open_dir(dirfd: RawFd, name: &CStr, stage: Stage) -> Result<OwnedFd, Fail> {
    // SAFETY: `name` is NUL-terminated.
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
    // SAFETY: openat returned a descriptor nothing else owns.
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
        current = Some(if !last || is_dir {
            open_or_make_dir(parent, name)?
        } else {
            open_or_make_file(parent, name)?
        });
    }
    current.ok_or(Fail(stage, libc::EINVAL))
}

fn open_or_make_dir(parent: RawFd, name: &CStr) -> Result<OwnedFd, Fail> {
    let stage = Stage::MountPoint;
    match open_dir(parent, name, stage) {
        Err(Fail(_, libc::ENOENT)) => {
            // SAFETY: `name` is NUL-terminated.
            if unsafe { libc::mkdirat(parent, name.as_ptr(), MOUNT_POINT_DIR_MODE) } != 0
                && child::errno() != libc::EEXIST
            {
                return Err(Fail::last(stage));
            }
            open_dir(parent, name, stage)
        }
        other => other,
    }
}

fn open_or_make_file(parent: RawFd, name: &CStr) -> Result<OwnedFd, Fail> {
    let stage = Stage::MountPoint;
    let flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `name` is NUL-terminated.
    let mut fd = unsafe { libc::openat(parent, name.as_ptr(), flags) };
    if fd < 0 && child::errno() == libc::ENOENT {
        // SAFETY: as above. mknodat never follows a symlink at `name`.
        let created = unsafe {
            libc::mknodat(
                parent,
                name.as_ptr(),
                libc::S_IFREG | MOUNT_POINT_FILE_MODE,
                0,
            )
        };
        check(created, stage)?;
        // SAFETY: as above.
        fd = unsafe { libc::openat(parent, name.as_ptr(), flags) };
    }
    // SAFETY: a checked openat result is a descriptor nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(check(fd, stage)?) };
    // O_PATH|O_NOFOLLOW opens a symlink itself rather than failing.
    // SAFETY: an all-zero stat is a valid buffer for fstat to fill.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is open and `stat` is writable.
    check(unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) }, stage)?;
    if stat.st_mode & libc::S_IFMT == libc::S_IFLNK {
        return Err(Fail(stage, libc::ELOOP));
    }
    Ok(fd)
}

/// Mount `fstype` from `source` onto the directory `target` refers to.
/// Async-signal-safe.
pub(crate) fn mount_at(
    source: &CStr,
    target: &OwnedFd,
    fstype: &CStr,
    flags: libc::c_ulong,
    options: &CStr,
    stage: Stage,
) -> Result<(), Fail> {
    mount(
        Some(source),
        FdPath::new(target.as_raw_fd()).as_c_str(),
        Some(fstype),
        flags,
        Some(options),
        stage,
    )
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
        mount(
            Some(host),
            FdPath::new(node.as_raw_fd()).as_c_str(),
            None,
            libc::MS_BIND,
            None,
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
        PSEUDO_FS_FLAGS,
        TMPFS_OPTIONS,
        Stage::MountShm,
    )?;
    for (name, target) in DEV_SYMLINKS {
        // SAFETY: both names are NUL-terminated and `dev` is open.
        let linked = unsafe { libc::symlinkat(target.as_ptr(), dev.as_raw_fd(), name.as_ptr()) };
        check(linked, Stage::DevSymlink)?;
    }
    Ok(())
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
mod tests;
