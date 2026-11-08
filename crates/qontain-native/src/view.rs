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
use crate::filesystem::{self, container_path_components, open_dir, open_in_root};
use anyhow::{Result, anyhow, bail};
use std::ffi::{CStr, CString};
use std::os::fd::AsRawFd;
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
        for path in SYSTEM_PATHS.iter().map(Path::new) {
            let Ok(meta) = std::fs::symlink_metadata(path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                let target = std::fs::read_link(path)?;
                plan.symlink(path, &target)?;
            } else {
                plan.bind(path, path, meta.is_dir(), true, libc::MS_RDONLY)?;
            }
            plan.identity.push(path.to_path_buf());
        }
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
        let mut writable = Vec::new();
        for node in DEV_NODES.iter().map(Path::new) {
            if node.exists() {
                // Not nodev: they are the devices.
                plan.bind_with(node, node, false, false, libc::MS_NOSUID | libc::MS_NOEXEC)?;
                if WRITABLE_DEV_NODES.contains(&node.to_str().unwrap_or_default()) {
                    writable.push((node.to_path_buf(), false));
                }
            }
        }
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
        let as_view = |Fail(_, e)| Fail(stage, e);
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
            match &entry.kind {
                EntryKind::Symlink { target } => {
                    let Some((name, parents)) = entry.components.split_last() else {
                        return Err(Fail(stage, libc::EINVAL));
                    };
                    let parent = if parents.is_empty() {
                        None
                    } else {
                        Some(open_in_root(&root, parents, true).map_err(as_view)?)
                    };
                    let dirfd = parent.as_ref().unwrap_or(&root).as_raw_fd();
                    check(
                        unsafe { libc::symlinkat(target.as_ptr(), dirfd, name.as_ptr()) },
                        stage,
                    )?;
                }
                EntryKind::Bind {
                    source,
                    is_dir,
                    recursive,
                    flags,
                } => {
                    let point = open_in_root(&root, &entry.components, *is_dir).map_err(as_view)?;
                    let rec = if *recursive { libc::MS_REC } else { 0 };
                    check(
                        unsafe {
                            libc::mount(
                                source.as_ptr(),
                                FdPath::new(point.as_raw_fd()).as_ptr(),
                                std::ptr::null(),
                                libc::MS_BIND | rec,
                                std::ptr::null(),
                            )
                        },
                        stage,
                    )?;
                    // A bind mount ignores flags until remounted, and `point`
                    // still refers to what is beneath the new mount.
                    drop(point);
                    let mounted =
                        open_in_root(&root, &entry.components, *is_dir).map_err(as_view)?;
                    check(
                        unsafe {
                            libc::mount(
                                std::ptr::null(),
                                FdPath::new(mounted.as_raw_fd()).as_ptr(),
                                std::ptr::null(),
                                libc::MS_BIND | libc::MS_REMOUNT | flags,
                                std::ptr::null(),
                            )
                        },
                        stage,
                    )?;
                }
            }
        }
        // Nothing can be created in the view itself.
        check(
            unsafe {
                libc::mount(
                    std::ptr::null(),
                    self.staging.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND
                        | libc::MS_REMOUNT
                        | libc::MS_RDONLY
                        | libc::MS_NOSUID
                        | libc::MS_NODEV
                        | libc::MS_NOEXEC,
                    std::ptr::null(),
                )
            },
            stage,
        )?;
        Ok(())
    }

    /// In init, inside the sandbox's namespaces: mount /proc and pivot into
    /// the view, detaching the host's tree.
    pub fn enter(&self) -> Result<(), Fail> {
        filesystem::pivot_into(&self.staging, &self.proc_dir)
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
        // address perms offset dev inode path
        let Some(path) = line.split_whitespace().nth(5) else {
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
    pub fn path_for(name: &str) -> PathBuf {
        Path::new(VIEW_STAGING_ROOT).join(name)
    }

    pub fn create(name: &str) -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let path = Self::path_for(name);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&path)
            .map_err(|e| anyhow!("Failed to create {}: {e}", path.display()))?;
        Ok(Self(path))
    }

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
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("qontain-view-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("root")).unwrap();
        std::fs::create_dir_all(dir.join("ro")).unwrap();
        std::fs::create_dir_all(dir.join("rw")).unwrap();
        dir
    }

    fn plan_for(dir: &Path, binds: &[ViewBind], maps: &str) -> Result<ViewPlan> {
        ViewPlan::new(
            &dir.join("staging"),
            &dir.join("root"),
            false,
            Path::new("/vm/root"),
            binds,
            Path::new("/bin/sh"),
            maps,
        )
    }

    fn bind(host: PathBuf, at: &str, read_only: bool) -> ViewBind {
        ViewBind {
            host,
            at: at.into(),
            read_only,
        }
    }

    fn entry<'a>(plan: &'a ViewPlan, at: &str) -> &'a EntryKind {
        &plan
            .entries
            .iter()
            .find(|e| e.at == Path::new(at))
            .unwrap_or_else(|| panic!("{at} not in {:?}", plan.entries))
            .kind
    }

    #[test]
    fn read_only_binds_are_read_only_and_not_recursive() {
        let dir = scratch("ro");
        let plan = plan_for(
            &dir,
            &[
                bind(dir.join("ro"), "/vm/volumes/0", true),
                bind(dir.join("rw"), "/vm/volumes/1", false),
            ],
            "",
        )
        .unwrap();
        let EntryKind::Bind {
            flags, recursive, ..
        } = entry(&plan, "/vm/volumes/0")
        else {
            panic!("not a bind")
        };
        assert_ne!(flags & libc::MS_RDONLY, 0);
        assert_ne!(flags & libc::MS_NOSUID, 0);
        assert_ne!(flags & libc::MS_NODEV, 0);
        assert!(!recursive);
        let EntryKind::Bind { flags, .. } = entry(&plan, "/vm/volumes/1") else {
            panic!("not a bind")
        };
        assert_eq!(flags & libc::MS_RDONLY, 0);
        assert_ne!(flags & (libc::MS_NOSUID | libc::MS_NODEV), 0);
        // Only the read-write ones are writable through Landlock.
        let writable: Vec<&Path> = plan.writable().iter().map(|(p, _)| p.as_path()).collect();
        assert!(writable.contains(&Path::new("/vm/root")));
        assert!(writable.contains(&Path::new("/vm/volumes/1")));
        assert!(!writable.contains(&Path::new("/vm/volumes/0")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_read_only_root_stays_read_only_in_the_view() {
        let dir = scratch("roroot");
        let plan = ViewPlan::new(
            &dir.join("staging"),
            &dir.join("root"),
            true,
            Path::new("/vm/root"),
            &[],
            Path::new("/bin/sh"),
            "",
        )
        .unwrap();
        let EntryKind::Bind { flags, .. } = entry(&plan, "/vm/root") else {
            panic!("not a bind")
        };
        assert_ne!(flags & libc::MS_RDONLY, 0);
        assert!(
            !plan
                .writable()
                .iter()
                .any(|(p, _)| p == Path::new("/vm/root"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn system_libraries_are_read_only_at_their_host_paths() {
        let dir = scratch("system");
        let plan = plan_for(&dir, &[], "").unwrap();
        let usr = entry(&plan, "/usr");
        let EntryKind::Bind { source, flags, .. } = usr else {
            panic!("/usr is a symlink?")
        };
        assert_eq!(source.as_bytes(), b"/usr");
        assert_ne!(flags & libc::MS_RDONLY, 0);
        // Symlinked system directories (merged /usr) stay symlinks.
        if std::fs::symlink_metadata("/lib64").is_ok_and(|m| m.file_type().is_symlink()) {
            let EntryKind::Symlink { target } = entry(&plan, "/lib64") else {
                panic!("/lib64 bound instead of linked")
            };
            assert_eq!(
                target.as_bytes(),
                std::fs::read_link("/lib64").unwrap().as_os_str().as_bytes()
            );
        }
        // The program is under /usr or bound by itself, read-only.
        let program = plan.program().to_path_buf();
        assert!(program.is_absolute());
        if !program.starts_with("/usr") && !program.starts_with("/lib") {
            assert!(matches!(
                entry(&plan, program.to_str().unwrap()),
                EntryKind::Bind { .. }
            ));
        }
        // Nothing of the host's tree beyond these.
        for at in plan.entries.iter().map(|e| &e.at) {
            assert!(
                SYSTEM_PATHS.iter().any(|s| at.starts_with(s))
                    || at.starts_with("/dev")
                    || at.starts_with("/vm")
                    || *at == program,
                "unexpected {}",
                at.display()
            );
        }
        // /dev/kvm (when present) and /dev/null are writable; nothing else
        // under /dev is.
        let writable_dev: Vec<&Path> = plan
            .writable()
            .iter()
            .map(|(p, _)| p.as_path())
            .filter(|p| p.starts_with("/dev"))
            .collect();
        assert!(writable_dev.contains(&Path::new("/dev/null")));
        assert!(!writable_dev.contains(&Path::new("/dev/urandom")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn libraries_outside_the_system_directories_get_their_directory() {
        let dir = scratch("libs");
        let lib_dir = dir.join("opt/krun/lib");
        std::fs::create_dir_all(&lib_dir).unwrap();
        let maps = format!(
            "7f00-7f01 r-xp 00000000 08:01 1 /usr/lib64/libc.so.6\n\
             7f01-7f02 r-xp 00000000 08:01 2 {}/libkrun.so.1.9.0\n\
             7f02-7f03 r--p 00000000 08:01 2 {}/libkrun.so.1.9.0\n\
             7f03-7f04 rw-p 00000000 00:00 0 [heap]\n\
             7f04-7f05 r-xp 00000000 08:01 3 /tmp/data.bin\n\
             7f05-7f06 r-xp 00000000 08:01 4 /libroot.so\n",
            lib_dir.display(),
            lib_dir.display()
        );
        assert_eq!(
            library_dirs(&maps),
            [PathBuf::from("/usr/lib64"), lib_dir.clone()]
        );
        let plan = plan_for(&dir, &[], &maps).unwrap();
        let EntryKind::Bind { flags, .. } = entry(&plan, lib_dir.to_str().unwrap()) else {
            panic!("library directory not bound")
        };
        assert_ne!(flags & libc::MS_RDONLY, 0);
        assert!(!plan.entries.iter().any(|e| e.at == Path::new("/usr/lib64")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn overlapping_or_reserved_locations_are_refused() {
        let dir = scratch("overlap");
        for (binds, why) in [
            (
                vec![bind(dir.join("ro"), "/vm/root/x", true)],
                "under the root",
            ),
            (vec![bind(dir.join("ro"), "/vm", true)], "above the root"),
            (vec![bind(dir.join("ro"), "/usr/x", true)], "in /usr"),
            (vec![bind(dir.join("ro"), "/proc", true)], "at /proc"),
            (vec![bind(dir.join("ro"), "/dev/x", true)], "in /dev"),
            (vec![bind(dir.join("ro"), "/vm/../etc", true)], "with .."),
            (vec![bind(dir.join("ro"), "vm/x", true)], "relative"),
            (
                vec![
                    bind(dir.join("ro"), "/vm/a", true),
                    bind(dir.join("rw"), "/vm/a", false),
                ],
                "twice",
            ),
            (
                vec![bind(dir.join("missing"), "/vm/m", true)],
                "missing source",
            ),
        ] {
            assert!(plan_for(&dir, &binds, "").is_err(), "accepted a bind {why}");
        }
        plan_for(&dir, &[bind(dir.join("ro"), "/vm/ro", true)], "").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
