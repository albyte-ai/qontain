use super::*;
use crate::child::Pipe;
use crate::test_support::{
    Scratch, cstring as c_path, in_child, in_user_namespace, is_root, require_user_namespaces, wait,
};
use rstest::rstest;
use std::os::unix::fs::PermissionsExt;

const TMPFS_MAGIC: i64 = 0x0102_1994;
const DEVPTS_SUPER_MAGIC: i64 = 0x1cd1;
/// The bits of a file mode that are its permissions.
const PERMISSION_BITS: u32 = 0o777;

/// This process's umask, read without changing it.
fn umask() -> u32 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let value = status
        .lines()
        .find_map(|line| line.strip_prefix("Umask:"))
        .expect("no Umask in /proc/self/status");
    u32::from_str_radix(value.trim(), 8).unwrap()
}

fn open_root(dir: &Path) -> OwnedFd {
    open_dir(libc::AT_FDCWD, &c_path(dir), Stage::OpenRoot).unwrap()
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn volume(host: &Path, at: &str, read_only: bool) -> BindMount {
    BindMount {
        host_path: host.display().to_string(),
        container_path: at.into(),
        read_only,
    }
}

#[rstest]
#[case::nested("/data/x", &["data", "x"])]
#[case::doubled_and_trailing_slashes("/data//x/", &["data", "x"])]
#[case::one_component("/out", &["out"])]
fn container_paths_split_into_their_components(#[case] path: &str, #[case] parts: &[&str]) {
    assert_eq!(container_path_components(path).unwrap(), parts);
}

#[rstest]
#[case::relative("data", "absolute")]
#[case::empty("", "absolute")]
#[case::the_root("/", "the root")]
#[case::only_slashes("//", "the root")]
#[case::dot_dot("/a/../etc", "'..'")]
#[case::leading_dot_dot("/..", "'..'")]
#[case::dot("/a/./b", "'.'")]
#[case::trailing_dot("/a/.", "'.'")]
fn container_paths_must_be_absolute_and_plain(#[case] path: &str, #[case] why: &str) {
    let error = container_path_components(path).unwrap_err().to_string();
    assert!(error.contains(why), "{path:?}: {error}");
}

#[test]
fn the_topmost_directory_others_cannot_search_is_found_above_the_root() {
    let scratch = Scratch::new("fs-ancestor");
    let dir = std::fs::canonicalize(&scratch.0).unwrap();
    let root = dir.join("home/.qontain/images/x/rootfs");
    std::fs::create_dir_all(&root).unwrap();
    let program = dir.join("home/bin/vmm");
    std::fs::create_dir_all(program.parent().unwrap()).unwrap();
    std::fs::write(&program, "").unwrap();
    assert!(unsearchable_ancestor(&root).unwrap().is_none());
    // The root itself is not an ancestor: its own mode travels with it.
    set_mode(&root, 0o700);
    assert!(unsearchable_ancestor(&root).unwrap().is_none());
    set_mode(&dir.join("home/.qontain"), 0o700);
    set_mode(&dir.join("home"), 0o550);
    let (ancestor, rest) = unsearchable_ancestor(&root).unwrap().unwrap();
    assert_eq!(ancestor, dir.join("home"));
    assert_eq!(rest, [".qontain", "images", "x", "rootfs"]);
    // Paths under one such directory share its shadow.
    let shadows = Shadow::plan(&[root.clone(), program, dir.join("home")]).unwrap();
    assert_eq!(shadows.len(), 1);
    let kinds: Vec<bool> = shadows[0].targets.iter().map(|t| t.is_dir).collect();
    assert_eq!(kinds, [true, false]);
    assert_eq!(
        shadows[0].targets[0].path.as_bytes(),
        root.as_os_str().as_bytes()
    );
    for d in ["home", "home/.qontain"] {
        set_mode(&dir.join(d), 0o755);
    }
}

#[test]
fn more_hidden_paths_than_a_shadow_can_hold_are_refused() {
    let scratch = Scratch::new("fs-many");
    let dir = std::fs::canonicalize(&scratch.0).unwrap();
    let paths: Vec<PathBuf> = (0..=MAX_REACHABLE)
        .map(|i| dir.join(format!("private/{i}")))
        .collect();
    for path in &paths {
        std::fs::create_dir_all(path).unwrap();
    }
    set_mode(&dir.join("private"), 0o700);
    let error = Shadow::plan(&paths).err().unwrap().to_string();
    assert!(error.contains("too many sandbox paths"), "{error}");
    assert_eq!(Shadow::plan(&paths[..MAX_REACHABLE]).unwrap().len(), 1);
    set_mode(&dir.join("private"), 0o755);
}

#[test]
fn a_hidden_path_that_does_not_exist_is_an_error() {
    let error = Shadow::plan(&["/nonexistent/qontain".into()])
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("/nonexistent/qontain"), "{error}");
}

#[test]
fn mount_points_are_created_inside_the_root() {
    let scratch = Scratch::new("fs-create");
    let root = open_root(&scratch.0);
    open_in_root(&root, &[c"a", c"b"], true).unwrap();
    open_in_root(&root, &[c"a", c"file"], false).unwrap();
    assert!(scratch.path("a/b").is_dir());
    let file = std::fs::metadata(scratch.path("a/file")).unwrap();
    assert!(file.is_file());
    assert_eq!(
        file.permissions().mode() & PERMISSION_BITS,
        MOUNT_POINT_FILE_MODE & !umask()
    );
    // Existing ones are opened as they are.
    open_in_root(&root, &[c"a", c"b"], true).unwrap();
    open_in_root(&root, &[c"a", c"file"], false).unwrap();
    let none: [&CStr; 0] = [];
    assert_eq!(
        open_in_root(&root, &none, true).unwrap_err(),
        Fail(Stage::MountPoint, libc::EINVAL)
    );
}

#[test]
fn symlinks_in_the_image_never_redirect_a_mount_point() {
    let scratch = Scratch::new("fs-symlink");
    let outside = Scratch::new("fs-outside");
    std::os::unix::fs::symlink(&outside.0, scratch.path("evil")).unwrap();
    std::os::unix::fs::symlink(outside.path("f"), scratch.path("evil-file")).unwrap();
    std::fs::write(outside.path("f"), "").unwrap();
    let root = open_root(&scratch.0);

    let error = open_in_root(&root, &[c"evil", c"created"], true).unwrap_err();
    assert_eq!(error, Fail(Stage::MountPoint, libc::ENOTDIR));
    assert!(open_in_root(&root, &[c"evil"], true).is_err());
    assert_eq!(
        open_in_root(&root, &[c"evil-file"], false).unwrap_err(),
        Fail(Stage::MountPoint, libc::ELOOP)
    );
    assert!(
        !outside.path("created").exists(),
        "followed the image symlink"
    );
}

#[test]
fn a_mount_point_that_cannot_be_created_is_reported() {
    if is_root() {
        eprintln!("SKIP: root creates in read-only directories");
        return;
    }
    let scratch = Scratch::new("fs-readonly");
    set_mode(&scratch.0, 0o555);
    let root = open_root(&scratch.0);
    for is_dir in [true, false] {
        assert_eq!(
            open_in_root(&root, &[c"missing"], is_dir).unwrap_err(),
            Fail(Stage::MountPoint, libc::EACCES)
        );
    }
    set_mode(&scratch.0, 0o755);
}

#[test]
fn a_bind_mount_keeps_the_flags_its_filesystem_has() {
    // /proc is nosuid,nodev,noexec,relatime everywhere.
    let flags = inherited_flags(Path::new("/proc"));
    assert_ne!(flags & libc::MS_NOEXEC, 0);
    assert_ne!(flags & libc::MS_RELATIME, 0);
    assert_eq!(flags & libc::MS_NOATIME, 0);
    assert_eq!(inherited_flags(Path::new("/nonexistent/qontain")), 0);
}

#[rstest]
#[case::read_only(true, libc::MS_BIND, libc::MS_RDONLY)]
#[case::read_write(false, libc::MS_BIND | libc::MS_REC, 0)]
fn volumes_are_bound_nosuid_nodev_and_read_only_ones_alone(
    #[case] read_only: bool,
    #[case] bind_flags: libc::c_ulong,
    #[case] read_only_flag: libc::c_ulong,
) {
    let scratch = Scratch::new("fs-volume");
    let plan = VolumePlan::new(&volume(&scratch.0, "/data/x", read_only)).unwrap();
    assert_eq!(plan.bind_flags, bind_flags);
    assert_eq!(
        plan.remount_flags,
        libc::MS_BIND
            | libc::MS_REMOUNT
            | ROOT_FLAGS
            | read_only_flag
            | inherited_flags(&scratch.0)
    );
    assert_eq!(plan.components, [c"data".to_owned(), c"x".to_owned()]);
    assert!(plan.is_dir);
    assert_eq!(plan.source.as_bytes(), scratch.0.as_os_str().as_bytes());
}

#[test]
fn a_file_volume_is_mounted_on_a_file() {
    let scratch = Scratch::new("fs-file-volume");
    std::fs::write(scratch.path("f"), "").unwrap();
    let plan = VolumePlan::new(&volume(&scratch.path("f"), "/f", true)).unwrap();
    assert!(!plan.is_dir);
}

#[rstest]
#[case::missing_source("/nonexistent/qontain", "/data", "volume source")]
#[case::dot_dot_target("", "/data/../../etc", "'..'")]
fn volumes_are_checked_before_fork(#[case] host: &str, #[case] at: &str, #[case] why: &str) {
    let scratch = Scratch::new("fs-plan");
    let host = if host.is_empty() {
        scratch.0.clone()
    } else {
        PathBuf::from(host)
    };
    let error = MountPlan::new(
        &scratch.0,
        None,
        false,
        &[volume(&host, at, false)],
        true,
        &[],
    )
    .err()
    .unwrap()
    .to_string();
    assert!(error.contains(why), "{error}");
}

#[test]
fn a_missing_root_is_refused() {
    let error = MountPlan::new(
        Path::new("/nonexistent/qontain"),
        None,
        false,
        &[],
        true,
        &[],
    )
    .err()
    .unwrap()
    .to_string();
    assert!(error.contains("does not exist"), "{error}");
}

fn layer_in(dir: &Path) -> Layer {
    Layer {
        dir: dir.to_path_buf(),
        managed: false,
    }
}

#[test]
fn overlay_options_name_the_image_and_the_layer_byte_for_byte() {
    use std::ffi::OsStr;
    let lower = Path::new(OsStr::from_bytes(b"/images/caf\xe9/rootfs"));
    let options = overlay_options(lower, &layer_in(Path::new("/run/layers/a"))).unwrap();
    assert_eq!(
        options.as_bytes(),
        b"lowerdir=/images/caf\xe9/rootfs,upperdir=/run/layers/a/upper,workdir=/run/layers/a/work"
    );
}

#[rstest]
#[case::comma("/images/a,b")]
#[case::colon("/images/a:b")]
#[case::backslash("/images/a\\b")]
fn overlay_options_cannot_be_split_by_a_path(#[case] lower: &str) {
    let error = overlay_options(Path::new(lower), &layer_in(Path::new("/run/layers/a")))
        .unwrap_err()
        .to_string();
    assert!(error.contains("overlay paths cannot contain"), "{error}");
    let error = overlay_options(Path::new("/images/x"), &layer_in(Path::new(lower)))
        .unwrap_err()
        .to_string();
    assert!(error.contains("overlay paths cannot contain"), "{error}");
}

#[rstest]
#[case::read_only(RootfsMode::ReadOnly)]
#[case::private(RootfsMode::Private)]
fn a_root_that_is_not_overlaid_has_no_layer(#[case] mode: RootfsMode) {
    let scratch = Scratch::new("fs-nolayer");
    assert!(Layer::prepare_in(&scratch.0, "x", &mode).unwrap().is_none());
    assert!(!scratch.path("x").exists());
}

#[test]
fn a_callers_layer_gets_its_directories_and_is_left_to_the_caller() {
    if !kernel_has_overlayfs() {
        eprintln!("SKIP: no overlayfs on this host");
        return;
    }
    let scratch = Scratch::new("fs-layer");
    let mode = RootfsMode::Overlay {
        layer_dir: scratch.path("mine"),
    };
    let layer = Layer::prepare_in(&scratch.path("managed"), "x", &mode)
        .unwrap()
        .unwrap();
    assert_eq!(layer.dir(), scratch.path("mine"));
    assert!(scratch.path("mine/upper").is_dir() && scratch.path("mine/work").is_dir());
    drop(layer);
    assert!(
        scratch.path("mine/upper").is_dir(),
        "the caller's layer was removed"
    );
    assert!(!scratch.path("managed").exists());
}

#[test]
fn a_managed_layer_replaces_a_dead_runs_and_goes_with_the_sandbox() {
    if !kernel_has_overlayfs() {
        eprintln!("SKIP: no overlayfs on this host");
        return;
    }
    let scratch = Scratch::new("fs-managed");
    let managed = scratch.path("layers");
    std::fs::create_dir_all(managed.join("agent/upper")).unwrap();
    std::fs::write(managed.join("agent/upper/leftover"), "").unwrap();
    let layer = Layer::prepare_in(&managed, "agent", &RootfsMode::ManagedOverlay)
        .unwrap()
        .unwrap();
    assert!(
        !managed.join("agent/upper/leftover").exists(),
        "a dead run's writes survived"
    );
    assert!(managed.join("agent/work").is_dir());
    drop(layer);
    assert!(!managed.join("agent").exists());
}

#[test]
fn without_root_no_managed_layer_can_be_made() {
    if is_root() || !kernel_has_overlayfs() {
        eprintln!("SKIP: needs overlayfs and no root");
        return;
    }
    let error = Layer::prepare("qontain-unit-test", &RootfsMode::ManagedOverlay)
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains(MANAGED_LAYER_ROOT), "{error}");
}

/// A sandbox tree for the mount tests: an image root with a symlink out of
/// it, a read-only volume with a filesystem mounted inside it, and a
/// read-write volume. Built twice: on disk, for planning, and on a tmpfs
/// in the test's user namespace, whose mounts are not locked as the host's
/// are there.
struct Tree {
    scratch: Scratch,
    dirs: Vec<CString>,
    files: Vec<CString>,
}

impl Tree {
    /// A read-only root must already hold its mount points, as images do.
    const DIRS: [&'static str; 13] = [
        "root",
        "root/etc",
        "root/dev",
        "root/tmp",
        "root/proc",
        "root/data",
        "root/data/ro",
        "root/data/rw",
        "ro",
        "ro/nested",
        "rw",
        "private",
        "private/rootfs",
    ];
    const FILES: [&'static str; 2] = ["root/marker", "private/secret"];

    fn new(tag: &str) -> Self {
        let scratch = Scratch::new(tag);
        let dirs = Self::DIRS
            .iter()
            .map(|d| c_path(&scratch.path(d)))
            .collect();
        let files = Self::FILES
            .iter()
            .map(|f| c_path(&scratch.path(f)))
            .collect();
        let tree = Self {
            scratch,
            dirs,
            files,
        };
        tree.build_on_disk();
        tree
    }

    fn build_on_disk(&self) {
        for dir in Self::DIRS {
            std::fs::create_dir_all(self.path(dir)).unwrap();
        }
        for file in Self::FILES {
            std::fs::write(self.path(file), "").unwrap();
        }
        std::os::unix::fs::symlink("/etc", self.path("root/evil")).unwrap();
    }

    fn path(&self, name: &str) -> PathBuf {
        self.scratch.path(name)
    }

    fn c(&self, name: &str) -> CString {
        c_path(&self.path(name))
    }

    /// In the child: the same tree on a tmpfs, with a tmpfs inside the
    /// read-only volume. Async-signal-safe; false if it fails.
    fn build_in_namespace(&self, top: &CStr, nested: &CStr, evil: &CStr) -> bool {
        let tmpfs =
            |at: &CStr| mount(Some(c"tmpfs"), at, Some(c"tmpfs"), 0, None, Stage::MountTmp).is_ok();
        // SAFETY: every path is NUL-terminated.
        unsafe {
            tmpfs(top)
                && self
                    .dirs
                    .iter()
                    .all(|d| libc::mkdir(d.as_ptr(), 0o755) == 0)
                && self.files.iter().all(|f| {
                    let fd = libc::open(f.as_ptr(), libc::O_CREAT | libc::O_WRONLY, 0o644);
                    fd >= 0 && libc::close(fd) == 0
                })
                && libc::symlink(c"/etc".as_ptr(), evil.as_ptr()) == 0
                && tmpfs(nested)
        }
    }
}

/// errno of `ret` if it failed, else 0. Async-signal-safe.
fn errno_of(ret: libc::c_int) -> i32 {
    if ret < 0 { child::errno() } else { 0 }
}

fn fs_type(path: &CStr) -> i64 {
    // SAFETY: an all-zero statfs is a valid buffer for statfs to fill.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is NUL-terminated and `stat` writable.
    unsafe { libc::statfs(path.as_ptr(), &mut stat) };
    stat.f_type as i64
}

fn stat_of(path: &CStr) -> libc::stat {
    // SAFETY: an all-zero stat is a valid buffer for stat to fill.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is NUL-terminated and `stat` writable.
    unsafe { libc::stat(path.as_ptr(), &mut stat) };
    stat
}

/// statvfs flags a sandbox root and its volumes have, and a pseudo
/// filesystem too.
const ROOT_ST_FLAGS: libc::c_ulong = libc::ST_NOSUID | libc::ST_NODEV;
const PSEUDO_FS_ST_FLAGS: libc::c_ulong = libc::ST_NOSUID | libc::ST_NODEV | libc::ST_NOEXEC;
/// statvfs flags /dev and /dev/pts have: device nodes, so not nodev.
const DEV_ST_FLAGS: libc::c_ulong = libc::ST_NOSUID | libc::ST_NOEXEC;

fn has_flags(path: &CStr, flags: libc::c_ulong) -> bool {
    // SAFETY: an all-zero statvfs is a valid buffer for statvfs to fill.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is NUL-terminated and `stat` writable.
    unsafe { libc::statvfs(path.as_ptr(), &mut stat) == 0 && stat.f_flag & flags == flags }
}

/// Whether this kernel has overlayfs, read without the code under test.
fn kernel_has_overlayfs() -> bool {
    std::fs::read_to_string("/proc/filesystems").is_ok_and(|list| list.contains("\toverlay\n"))
}

#[rstest]
#[case::listed(Some("nodev\tsysfs\n\text4\nnodev\toverlay\n"), true)]
#[case::not_listed(Some("nodev\tsysfs\n\text4\n"), false)]
#[case::unreadable(None, false)]
fn overlayfs_support_is_read_from_the_kernels_list(
    #[case] list: Option<&str>,
    #[case] supported: bool,
) {
    let scratch = Scratch::new("fs-filesystems");
    let path = scratch.path("filesystems");
    if let Some(list) = list {
        std::fs::write(&path, list).unwrap();
    }
    assert_eq!(overlay_supported(&path), supported);
}

fn create(path: &CStr) -> i32 {
    // SAFETY: `path` is NUL-terminated.
    errno_of(unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
            0o644,
        )
    })
}

#[test]
fn the_host_side_mounts_give_a_read_only_root_dev_tmp_and_volumes_as_asked() {
    require_user_namespaces!();
    let tree = Tree::new("fs-mounts");
    let volumes = [
        volume(&tree.path("ro"), "/data/ro", true),
        volume(&tree.path("rw"), "/data/rw", false),
    ];
    let plan = MountPlan::new(&tree.path("root"), None, false, &volumes, true, &[]).unwrap();
    let pipe = Pipe::new().unwrap();
    let reporter = Reporter::new(&pipe.write);
    let paths = [
        "",
        "ro/nested",
        "root/evil",
        "root/new",
        "root/dev/null",
        "root/tmp",
        "root/dev/pts",
        "root/dev/shm",
        "root/dev/fd",
        "root/data/ro/probe",
        "root/data/ro/nested",
        "root/data/ro/nested/probe",
        "root/data/rw/probe",
        "root/data/ro",
        "root",
        "root/data/rw",
        "root/dev",
    ]
    .map(|p| tree.c(p));
    let code = in_user_namespace(libc::CLONE_NEWNS, || {
        let [
            top,
            nested,
            evil,
            new,
            null,
            tmp,
            pts,
            shm,
            fd,
            ro_probe,
            ro_nested,
            ro_nested_probe,
            rw_probe,
            ro,
            top_root,
            rw_dir,
            dev,
        ] = &paths;
        if !tree.build_in_namespace(top, nested, evil) {
            return 1;
        }
        if make_mounts_private().is_err() || plan.mount_host_side(&reporter).is_err() {
            return 2;
        }
        let mut link = [0u8; 32];
        // SAFETY: `fd` is NUL-terminated and `link` writable.
        let len = unsafe { libc::readlink(fd.as_ptr(), link.as_mut_ptr().cast(), link.len()) };
        // SAFETY: `new` is NUL-terminated.
        let checks = [
            errno_of(unsafe { libc::mkdir(new.as_ptr(), 0o755) }) == libc::EROFS,
            stat_of(null).st_mode & libc::S_IFMT == libc::S_IFCHR,
            fs_type(tmp) == TMPFS_MAGIC,
            fs_type(pts) == DEVPTS_SUPER_MAGIC,
            fs_type(shm) == TMPFS_MAGIC,
            has_flags(shm, PSEUDO_FS_ST_FLAGS),
            has_flags(top_root, ROOT_ST_FLAGS),
            has_flags(ro, ROOT_ST_FLAGS),
            has_flags(rw_dir, ROOT_ST_FLAGS),
            len > 0 && &link[..len as usize] == b"/proc/self/fd",
            create(ro_probe) == libc::EROFS,
            // The tmpfs inside the read-only volume is not brought along:
            // its mount point is a directory of the read-only bind.
            stat_of(ro_nested).st_dev == stat_of(ro).st_dev,
            create(ro_nested_probe) == libc::EROFS,
            create(rw_probe) == 0,
            has_flags(dev, DEV_ST_FLAGS) && !has_flags(dev, libc::ST_RELATIME),
            has_flags(pts, DEV_ST_FLAGS),
        ];
        match checks.iter().position(|held| !held) {
            Some(i) => 10 + i as i32,
            None => 0,
        }
    });
    assert_eq!(code, 0, "mount check failed (see exit code)");
    // Writes to the read-write volume land in its host directory; the
    // host saw none of the sandbox's mounts.
    drop(pipe.write);
    let reports = child::collect_reports(&pipe.read, child::SETUP_TIMEOUT).unwrap();
    assert!(reports.fatal.is_none());
    assert!(
        !tree.path("root/dev/null").exists(),
        "a mount reached the host"
    );
}

#[test]
fn a_volume_behind_an_image_symlink_is_refused_where_it_would_have_landed() {
    require_user_namespaces!();
    let tree = Tree::new("fs-escape");
    let volumes = [volume(&tree.path("rw"), "/evil/qontain-escape", false)];
    let plan = MountPlan::new(&tree.path("root"), None, true, &volumes, false, &[]).unwrap();
    let pipe = Pipe::new().unwrap();
    let reporter = Reporter::new(&pipe.write);
    let [top, nested, evil] = ["", "ro/nested", "root/evil"].map(|p| tree.c(p));
    let code = in_user_namespace(libc::CLONE_NEWNS, || {
        if !tree.build_in_namespace(&top, &nested, &evil) {
            return 1;
        }
        match plan.mount_host_side(&reporter) {
            Err(Fail(Stage::MountPoint, libc::ENOTDIR)) => 0,
            _ => 2,
        }
    });
    assert_eq!(code, 0);
    assert!(!Path::new("/etc/qontain-escape").exists());
}

#[test]
fn without_overlayfs_the_root_is_bound_and_the_failure_reported() {
    require_user_namespaces!();
    let tree = Tree::new("fs-overlay");
    std::fs::create_dir_all(tree.path("layer")).unwrap();
    let layer = layer_in(&tree.path("layer"));
    let plan = MountPlan::new(&tree.path("root"), Some(&layer), false, &[], false, &[]).unwrap();
    let pipe = Pipe::new().unwrap();
    let reporter = Reporter::new(&pipe.write);
    let [top, nested, evil, layer_dir, upper, work, new] = [
        "",
        "ro/nested",
        "root/evil",
        "layer",
        "layer/upper",
        "layer/work",
        "root/new",
    ]
    .map(|p| tree.c(p));
    let code = in_user_namespace(libc::CLONE_NEWNS, || {
        // SAFETY: every path is NUL-terminated.
        let made = tree.build_in_namespace(&top, &nested, &evil)
            && [&layer_dir, &upper, &work]
                .iter()
                .all(|d| unsafe { libc::mkdir(d.as_ptr(), 0o755) } == 0);
        if !made || plan.mount_host_side(&reporter).is_err() {
            return 1;
        }
        // SAFETY: `new` is NUL-terminated.
        match errno_of(unsafe { libc::mkdir(new.as_ptr(), 0o755) }) {
            // An overlay: writable.
            0 => 0,
            // The read-only bind it fell back to.
            libc::EROFS => 3,
            _ => 2,
        }
    });
    drop(pipe.write);
    let reports = child::collect_reports(&pipe.read, child::SETUP_TIMEOUT).unwrap();
    match code {
        0 => assert!(reports.warnings.is_empty()),
        3 => assert_eq!(reports.warnings.len(), 1, "{:?}", reports.warnings),
        _ => panic!("mounting failed (exit {code})"),
    }
    if let Some(warning) = reports.warnings.first() {
        assert_eq!(warning.0, Stage::MountOverlay);
    }
}

#[test]
fn a_shadow_hides_the_rest_of_an_unsearchable_ancestor() {
    require_user_namespaces!();
    let tree = Tree::new("fs-shadow");
    let rootfs = std::fs::canonicalize(tree.path("private/rootfs")).unwrap();
    set_mode(&tree.path("private"), 0o700);
    let plan = MountPlan::new(&tree.path("root"), None, true, &[], false, &[rootfs]).unwrap();
    set_mode(&tree.path("private"), 0o755);
    let pipe = Pipe::new().unwrap();
    let reporter = Reporter::new(&pipe.write);
    let [top, nested, evil, private, secret, kept] = [
        "",
        "ro/nested",
        "root/evil",
        "private",
        "private/secret",
        "private/rootfs",
    ]
    .map(|p| tree.c(p));
    let code = in_user_namespace(libc::CLONE_NEWNS, || {
        if !tree.build_in_namespace(&top, &nested, &evil) {
            return 1;
        }
        // SAFETY: `private` is NUL-terminated.
        unsafe { libc::chmod(private.as_ptr(), 0o700) };
        if plan.mount_host_side(&reporter).is_err() {
            return 2;
        }
        // SAFETY: as above.
        let secret_gone = unsafe { libc::access(secret.as_ptr(), libc::F_OK) } != 0;
        // SAFETY: as above.
        let rootfs_kept = unsafe { libc::access(kept.as_ptr(), libc::F_OK) } == 0;
        let shadowed = fs_type(&private) == TMPFS_MAGIC && has_flags(&private, PSEUDO_FS_ST_FLAGS);
        match (secret_gone, rootfs_kept, shadowed) {
            (true, true, true) => 0,
            _ => 3,
        }
    });
    assert_eq!(code, 0);
}

#[test]
fn entering_the_root_leaves_nothing_of_the_host_but_proc() {
    require_user_namespaces!();
    let tree = Tree::new("fs-pivot");
    let plan = MountPlan::new(&tree.path("root"), None, false, &[], true, &[]).unwrap();
    let pipe = Pipe::new().unwrap();
    let reporter = Reporter::new(&pipe.write);
    let host_dir = c_path(&tree.scratch.0);
    let [top, nested, evil] = ["", "ro/nested", "root/evil"].map(|p| tree.c(p));
    let code = in_user_namespace(libc::CLONE_NEWNS | libc::CLONE_NEWPID, || {
        if !tree.build_in_namespace(&top, &nested, &evil) {
            return 1;
        }
        if make_mounts_private().is_err() || plan.mount_host_side(&reporter).is_err() {
            return 2;
        }
        // The first child in the new PID namespace, which can mount its /proc.
        // SAFETY: the child makes only async-signal-safe calls and exits.
        match unsafe { libc::fork() } {
            0 => {
                if plan.enter_root().is_err() {
                    child::exit_now(3);
                }
                let mut cwd = [0u8; 8];
                // SAFETY: the buffers are writable and the paths terminated.
                let checks = unsafe {
                    [
                        !libc::getcwd(cwd.as_mut_ptr().cast(), cwd.len()).is_null()
                            && cwd[..2] == *b"/\0",
                        libc::access(c"/marker".as_ptr(), libc::F_OK) == 0,
                        libc::access(c"/proc/self/status".as_ptr(), libc::F_OK) == 0,
                        libc::getpid() == 1,
                        libc::access(host_dir.as_ptr(), libc::F_OK) != 0,
                    ]
                };
                child::exit_now(match checks.iter().position(|held| !held) {
                    Some(i) => 10 + i as i32,
                    None => 0,
                })
            }
            pid if pid > 0 => wait(pid),
            _ => 4,
        }
    });
    assert_eq!(code, 0, "pivot check failed (see exit code)");
}

#[test]
fn mounts_outside_a_mount_namespace_of_ones_own_are_refused() {
    if is_root() {
        eprintln!("SKIP: root may change the host's mounts");
        return;
    }
    let code = in_child(|| match make_mounts_private() {
        Err(Fail(Stage::PrivateMounts, libc::EPERM)) => 0,
        _ => 1,
    });
    assert_eq!(code, 0);
}
