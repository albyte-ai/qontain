//! A minimal root for a VMM that needs nothing of the host but its guest's
//! files, its sockets, its shared libraries and /dev/kvm.
//!
//! The sandbox's first child, still host root in its private mount
//! namespace, mounts an empty tmpfs on a staging directory and bind-mounts
//! into it only:
//!
//! - the system's shared libraries and the loader's configuration
//!   (`/usr`, `/lib*`, `/etc/ld.so.*`), read-only, at their host paths;
//! - the directories of any other library the qontain process has mapped
//!   (libkrun installed outside /usr), read-only;
//! - the VMM program itself, read-only;
//! - /dev/kvm and the harmless /dev nodes;
//! - the guest root and the caller's binds (sockets, volumes), at the paths
//!   the caller chose, read-only where asked, all nosuid and nodev.
//!
//! The tmpfs is then made read-only. Creating the user namespace locks all
//! of it, so the VMM can neither unmount a bind to uncover what is beneath
//! nor clear a read-only flag. Init mounts /proc of the sandbox's own PID
//! namespace and pivots into the staging directory, detaching the host's
//! tree: nothing else of the host is reachable by path.

use crate::child::{Fail, FdPath, Stage, check};
use crate::filesystem::{self, container_path_components, mount, open_dir, open_in_root};
use anyhow::{Result, anyhow, bail};
use std::ffi::{CStr, CString};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Where staging directories for minimal roots live.
pub const VIEW_STAGING_ROOT: &str = "/run/qontain/views";
/// The view's own tmpfs holds only directories and empty mount points.
const VIEW_TMPFS_OPTIONS: &CStr = c"mode=755,size=64k";
/// Host paths the dynamic loader needs, exposed read-only at the same path.
/// Symlinks among them (merged /usr) are recreated as symlinks.
const SYSTEM_PATHS: [&str; 8] = [
    "/usr",
    "/lib",
    "/lib64",
    "/lib32",
    "/libx32",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
];
/// Device nodes the VMM may use; missing ones are left out.
const DEV_NODES: [&str; 5] = [
    "/dev/kvm",
    "/dev/null",
    "/dev/zero",
    "/dev/random",
    "/dev/urandom",
];
/// Device nodes the VMM writes.
const WRITABLE_DEV_NODES: [&str; 2] = ["/dev/kvm", "/dev/null"];
/// Paths a bind may not be placed at or under: init mounts /proc, and /dev
/// holds the device nodes.
const RESERVED: [&str; 2] = ["/proc", "/dev"];
const BIND_FLAGS: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV;
/// Device nodes are binds without nodev: they are the devices.
const DEV_NODE_FLAGS: libc::c_ulong = libc::MS_NOSUID | libc::MS_NOEXEC;
/// The view itself, once built: nothing can be created in it.
const SEALED_VIEW_FLAGS: libc::c_ulong = libc::MS_BIND
    | libc::MS_REMOUNT
    | libc::MS_RDONLY
    | libc::MS_NOSUID
    | libc::MS_NODEV
    | libc::MS_NOEXEC;
/// The staging directories are root's alone.
const STAGING_DIR_MODE: u32 = 0o700;
/// The field of a /proc/self/maps line that holds the mapped file.
const MAPS_PATH_FIELD: usize = 5;

/// What of the host a sandboxed VMM sees.
#[derive(Debug, Clone, Default)]
pub enum VmmView {
    /// The sandbox's private copy of the host mount tree: reads are
    /// confined only by the VMM's uid, writes also by Landlock. The TSI
    /// VMM, whose guest root and volumes are mounted beneath the root.
    #[default]
    HostTree,
    /// A minimal root (see the module docs). The guest root appears at
    /// `root_at`, each of `binds` at its `at`. Writes are allowed by
    /// Landlock only to the guest root (unless it is read-only), the
    /// read-write binds, /dev/kvm and /dev/null.
    Minimal {
        root_at: PathBuf,
        binds: Vec<ViewBind>,
    },
}

/// A host directory or file placed in a minimal VMM root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewBind {
    pub host: PathBuf,
    /// Where the VMM sees it: absolute, without '.' or '..'.
    pub at: PathBuf,
    /// Mounted read-only, and locked so, whatever the VMM or its guest do.
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EntryKind {
    Bind {
        source: CString,
        is_dir: bool,
        recursive: bool,
        flags: libc::c_ulong,
    },
    Symlink {
        target: CString,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    at: PathBuf,
    components: Vec<CString>,
    kind: EntryKind,
}

/// A minimal root, prepared before fork.
#[derive(Debug)]
pub(crate) struct ViewPlan {
    staging: CString,
    proc_dir: CString,
    entries: Vec<Entry>,
    program: PathBuf,
    writable: Vec<(PathBuf, bool)>,
}

impl ViewPlan {
    /// Plan the view for `program` (the VMM) with the guest root `root`.
    /// `maps` is the qontain process's /proc/self/maps, naming the shared
    /// libraries the VMM, which is the qontain binary again, will load.
    pub fn new(
        staging: &Path,
        root: &Path,
        root_read_only: bool,
        root_at: &Path,
        binds: &[ViewBind],
        program: &Path,
        maps: &str,
    ) -> Result<Self> {
        let mut plan = Planner::default();
        plan.system_paths()?;
        for dir in library_dirs(maps) {
            if plan.covered(&dir) {
                continue;
            }
            plan.bind(&dir, &dir, true, false, libc::MS_RDONLY)?;
            plan.identity.push(dir);
        }
        let program = std::fs::canonicalize(program)
            .map_err(|e| anyhow!("VMM program {}: {e}", program.display()))?;
        if !plan.covered(&program) {
            plan.bind(&program, &program, false, false, libc::MS_RDONLY)?;
        }
        let mut writable = plan.device_nodes()?;
        let read_only = if root_read_only { libc::MS_RDONLY } else { 0 };
        plan.placed(root_at)?;
        plan.bind(root, root_at, true, true, read_only)?;
        if !root_read_only {
            writable.push((root_at.to_path_buf(), true));
        }
        for bind in binds {
            plan.placed(&bind.at)?;
            let meta = std::fs::metadata(&bind.host)
                .map_err(|e| anyhow!("VMM bind source {}: {e}", bind.host.display()))?;
            // A read-only bind is not recursive: a submount beneath it would
            // keep its own, possibly writable, flags.
            let (recursive, flags) = if bind.read_only {
                (false, libc::MS_RDONLY)
            } else {
                (true, 0)
            };
            plan.bind(&bind.host, &bind.at, meta.is_dir(), recursive, flags)?;
            if !bind.read_only {
                writable.push((bind.at.clone(), meta.is_dir()));
            }
        }
        plan.check_disjoint()?;
        let cstring = |p: &Path| {
            CString::new(p.as_os_str().as_bytes())
                .map_err(|_| anyhow!("path contains a NUL byte: {}", p.display()))
        };
        Ok(Self {
            staging: cstring(staging)?,
            proc_dir: cstring(&staging.join("proc"))?,
            entries: plan.entries,
            program,
            writable,
        })
    }

    /// The program to execute, as the VMM sees it.
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Paths the VMM may write, as it sees them, and whether each is a
    /// directory.
    pub fn writable(&self) -> &[(PathBuf, bool)] {
        &self.writable
    }

    /// Build the view on the staging directory. Runs as host root in the
    /// sandbox's private mount namespace, after the guest root is mounted.
    /// Async-signal-safe.
    pub fn mount_host_side(&self) -> Result<(), Fail> {
        let stage = Stage::MountView;
        let staging = open_dir(libc::AT_FDCWD, &self.staging, stage)?;
        filesystem::mount_at(
            c"tmpfs",
            &staging,
            c"tmpfs",
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            VIEW_TMPFS_OPTIONS,
            stage,
        )?;
        drop(staging);
        // Re-open: the old fd still refers to the directory under the tmpfs.
        let root = open_dir(libc::AT_FDCWD, &self.staging, stage)?;
        open_in_root(&root, &[c"proc"], true).map_err(as_view)?;
        for entry in &self.entries {
            entry.mount(&root)?;
        }
        mount(None, &self.staging, None, SEALED_VIEW_FLAGS, None, stage)
    }

    /// In init, inside the sandbox's namespaces: mount /proc and pivot into
    /// the view, detaching the host's tree.
    pub fn enter(&self) -> Result<(), Fail> {
        filesystem::pivot_into(&self.staging, &self.proc_dir)
    }
}

/// A failure while resolving a mount point, as one building the view.
fn as_view(Fail(_, errno): Fail) -> Fail {
    Fail(Stage::MountView, errno)
}

impl Entry {
    /// Create the entry in the view rooted at `root`. Async-signal-safe.
    fn mount(&self, root: &OwnedFd) -> Result<(), Fail> {
        let stage = Stage::MountView;
        match &self.kind {
            EntryKind::Symlink { target } => {
                let Some((name, parents)) = self.components.split_last() else {
                    return Err(Fail(stage, libc::EINVAL));
                };
                let parent = if parents.is_empty() {
                    None
                } else {
                    Some(open_in_root(root, parents, true).map_err(as_view)?)
                };
                let dirfd = parent.as_ref().unwrap_or(root).as_raw_fd();
                // SAFETY: both strings are NUL-terminated and `dirfd` is open.
                check(
                    unsafe { libc::symlinkat(target.as_ptr(), dirfd, name.as_ptr()) },
                    stage,
                )
                .map(|_| ())
            }
            EntryKind::Bind {
                source,
                is_dir,
                recursive,
                flags,
            } => {
                let point = open_in_root(root, &self.components, *is_dir).map_err(as_view)?;
                let rec = if *recursive { libc::MS_REC } else { 0 };
                mount(
                    Some(source),
                    FdPath::new(point.as_raw_fd()).as_c_str(),
                    None,
                    libc::MS_BIND | rec,
                    None,
                    stage,
                )?;
                // A bind mount ignores flags until remounted, and `point`
                // still refers to what is beneath the new mount.
                drop(point);
                let mounted = open_in_root(root, &self.components, *is_dir).map_err(as_view)?;
                mount(
                    None,
                    FdPath::new(mounted.as_raw_fd()).as_c_str(),
                    None,
                    libc::MS_BIND | libc::MS_REMOUNT | flags,
                    None,
                    stage,
                )
            }
        }
    }
}

/// Builds the entry list, refusing entries that would overlap.
#[derive(Default)]
struct Planner {
    entries: Vec<Entry>,
    /// Paths exposed at their own host path: anything beneath them is
    /// already visible.
    identity: Vec<PathBuf>,
}

impl Planner {
    /// The loader's paths this host has, read-only at their own paths.
    fn system_paths(&mut self) -> Result<()> {
        for path in SYSTEM_PATHS.iter().map(Path::new) {
            let Ok(meta) = std::fs::symlink_metadata(path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                let target = std::fs::read_link(path)
                    .map_err(|e| anyhow!("cannot read the link {}: {e}", path.display()))?;
                self.symlink(path, &target)?;
            } else {
                self.bind(path, path, meta.is_dir(), true, libc::MS_RDONLY)?;
            }
            self.identity.push(path.to_path_buf());
        }
        Ok(())
    }

    /// The device nodes this host has, and those of them the VMM writes.
    fn device_nodes(&mut self) -> Result<Vec<(PathBuf, bool)>> {
        let mut writable = Vec::new();
        for node in DEV_NODES.iter().map(Path::new) {
            if !node.exists() {
                continue;
            }
            self.bind_with(node, node, false, false, DEV_NODE_FLAGS)?;
            if WRITABLE_DEV_NODES.iter().any(|w| Path::new(w) == node) {
                writable.push((node.to_path_buf(), false));
            }
        }
        Ok(writable)
    }

    fn covered(&self, path: &Path) -> bool {
        self.identity
            .iter()
            .any(|exposed| path.starts_with(exposed))
    }

    /// A caller-chosen location: plain, absolute, and not reserved.
    fn placed(&self, at: &Path) -> Result<()> {
        let text = at
            .to_str()
            .ok_or_else(|| anyhow!("VMM path {} is not UTF-8", at.display()))?;
        container_path_components(text)?;
        if let Some(reserved) = RESERVED
            .iter()
            .chain(SYSTEM_PATHS.iter())
            .map(Path::new)
            .find(|r| at.starts_with(r) || r.starts_with(at))
        {
            bail!(
                "VMM path {} overlaps {}, which the VMM's root provides",
                at.display(),
                reserved.display()
            );
        }
        Ok(())
    }

    fn components(at: &Path) -> Result<Vec<CString>> {
        let text = at
            .to_str()
            .ok_or_else(|| anyhow!("VMM path {} is not UTF-8", at.display()))?;
        container_path_components(text)?
            .into_iter()
            .map(|c| CString::new(c).map_err(|_| anyhow!("NUL in {}", at.display())))
            .collect()
    }

    fn bind(
        &mut self,
        host: &Path,
        at: &Path,
        is_dir: bool,
        recursive: bool,
        flags: libc::c_ulong,
    ) -> Result<()> {
        let inherited = filesystem::inherited_flags(host);
        self.bind_with(host, at, is_dir, recursive, BIND_FLAGS | flags | inherited)
    }

    fn bind_with(
        &mut self,
        host: &Path,
        at: &Path,
        is_dir: bool,
        recursive: bool,
        flags: libc::c_ulong,
    ) -> Result<()> {
        self.entries.push(Entry {
            at: at.to_path_buf(),
            components: Self::components(at)?,
            kind: EntryKind::Bind {
                source: CString::new(host.as_os_str().as_bytes())
                    .map_err(|_| anyhow!("NUL in {}", host.display()))?,
                is_dir,
                recursive,
                flags,
            },
        });
        Ok(())
    }

    fn symlink(&mut self, at: &Path, target: &Path) -> Result<()> {
        self.entries.push(Entry {
            at: at.to_path_buf(),
            components: Self::components(at)?,
            kind: EntryKind::Symlink {
                target: CString::new(target.as_os_str().as_bytes())
                    .map_err(|_| anyhow!("NUL in {}", target.display()))?,
            },
        });
        Ok(())
    }

    /// No entry may lie at or beneath another: making its mount point would
    /// create files in a bound host directory, or follow a symlink.
    fn check_disjoint(&self) -> Result<()> {
        for (i, a) in self.entries.iter().enumerate() {
            for b in &self.entries[i + 1..] {
                if a.at.starts_with(&b.at) || b.at.starts_with(&a.at) {
                    bail!(
                        "VMM paths {} and {} overlap",
                        a.at.display(),
                        b.at.display()
                    );
                }
            }
        }
        Ok(())
    }
}

/// Directories of the shared libraries in /proc/self/maps output, in order
/// of first appearance. A library in `/` itself is left out: exposing `/`
/// would expose everything.
fn library_dirs(maps: &str) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    for line in maps.lines() {
        let Some(path) = line.split_whitespace().nth(MAPS_PATH_FIELD) else {
            continue;
        };
        let path = Path::new(path);
        let is_library = path.is_absolute()
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".so") || n.contains(".so."));
        let Some(dir) = path.parent().filter(|d| is_library && *d != Path::new("/")) else {
            continue;
        };
        if !dirs.iter().any(|d| d == dir) {
            dirs.push(dir.to_path_buf());
        }
    }
    dirs
}

/// The staging directory of a sandbox's view, removed with the sandbox.
pub(crate) struct ViewDir(PathBuf);

impl ViewDir {
    /// Where the view of sandbox `name` is staged.
    pub fn path_for(name: &str) -> PathBuf {
        Path::new(VIEW_STAGING_ROOT).join(name)
    }

    /// Create the staging directory of sandbox `name`.
    pub fn create(name: &str) -> Result<Self> {
        Self::create_at(Self::path_for(name))
    }

    fn create_at(path: PathBuf) -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(STAGING_DIR_MODE)
            .create(&path)
            .map_err(|e| anyhow!("Failed to create {}: {e}", path.display()))?;
        Ok(Self(path))
    }

    /// The staging directory.
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ViewDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.0);
    }
}

#[cfg(test)]
mod tests;
