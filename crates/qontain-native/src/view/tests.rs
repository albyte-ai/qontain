use super::*;
use crate::test_support::{
    Scratch, cstring as c_path, in_user_namespace, require_user_namespaces, wait,
};
use rstest::rstest;

/// What every bind in a view gets.
const NOSUID_NODEV: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV;

/// root/ (the guest root), ro/ and rw/ (binds) and staging/.
fn scratch(tag: &str) -> Scratch {
    let scratch = Scratch::new(tag);
    for dir in ["root", "ro", "rw", "staging"] {
        std::fs::create_dir_all(scratch.path(dir)).unwrap();
    }
    scratch
}

fn plan_for(dir: &Scratch, binds: &[ViewBind], maps: &str) -> Result<ViewPlan> {
    ViewPlan::new(
        &dir.path("staging"),
        &dir.path("root"),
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

fn bind_flags(plan: &ViewPlan, at: &str) -> (libc::c_ulong, bool) {
    match entry(plan, at) {
        EntryKind::Bind {
            flags, recursive, ..
        } => (*flags, *recursive),
        EntryKind::Symlink { .. } => panic!("{at} is a symlink"),
    }
}

#[test]
fn read_only_binds_are_read_only_and_not_recursive() {
    let dir = scratch("view-ro");
    let plan = plan_for(
        &dir,
        &[
            bind(dir.path("ro"), "/vm/volumes/0", true),
            bind(dir.path("rw"), "/vm/volumes/1", false),
        ],
        "",
    )
    .unwrap();
    let (flags, recursive) = bind_flags(&plan, "/vm/volumes/0");
    assert_ne!(flags & libc::MS_RDONLY, 0);
    assert_eq!(flags & NOSUID_NODEV, NOSUID_NODEV);
    assert!(!recursive);
    let (flags, recursive) = bind_flags(&plan, "/vm/volumes/1");
    assert_eq!(flags & libc::MS_RDONLY, 0);
    assert_eq!(flags & NOSUID_NODEV, NOSUID_NODEV);
    assert!(recursive);
    // Only the read-write ones are writable through Landlock.
    let writable: Vec<&Path> = plan.writable().iter().map(|(p, _)| p.as_path()).collect();
    assert!(writable.contains(&Path::new("/vm/root")));
    assert!(writable.contains(&Path::new("/vm/volumes/1")));
    assert!(!writable.contains(&Path::new("/vm/volumes/0")));
}

#[test]
fn a_read_only_root_stays_read_only_in_the_view() {
    let dir = scratch("view-roroot");
    let plan = ViewPlan::new(
        &dir.path("staging"),
        &dir.path("root"),
        true,
        Path::new("/vm/root"),
        &[],
        Path::new("/bin/sh"),
        "",
    )
    .unwrap();
    let (flags, recursive) = bind_flags(&plan, "/vm/root");
    assert_ne!(flags & libc::MS_RDONLY, 0);
    assert!(recursive);
    assert!(
        !plan
            .writable()
            .iter()
            .any(|(p, _)| p == Path::new("/vm/root"))
    );
}

#[test]
fn a_file_bind_is_writable_as_a_file() {
    let dir = scratch("view-file");
    std::fs::write(dir.path("rw/socket"), "").unwrap();
    let plan = plan_for(
        &dir,
        &[bind(dir.path("rw/socket"), "/vm/socket", false)],
        "",
    )
    .unwrap();
    assert!(
        plan.writable()
            .contains(&(PathBuf::from("/vm/socket"), false))
    );
    assert!(matches!(
        entry(&plan, "/vm/socket"),
        EntryKind::Bind { is_dir: false, .. }
    ));
}

#[test]
fn system_libraries_are_read_only_at_their_host_paths() {
    let dir = scratch("view-system");
    let plan = plan_for(&dir, &[], "").unwrap();
    let EntryKind::Bind { source, flags, .. } = entry(&plan, "/usr") else {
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
}

#[test]
fn devices_are_bound_without_nodev_and_only_kvm_and_null_are_writable() {
    let dir = scratch("view-dev");
    let plan = plan_for(&dir, &[], "").unwrap();
    for node in DEV_NODES.iter().filter(|n| Path::new(n).exists()) {
        let (flags, recursive) = bind_flags(&plan, node);
        assert_eq!(flags, DEV_NODE_FLAGS, "{node}");
        assert!(!recursive);
    }
    let writable_dev: Vec<&Path> = plan
        .writable()
        .iter()
        .map(|(p, _)| p.as_path())
        .filter(|p| p.starts_with("/dev"))
        .collect();
    let expected: Vec<&Path> = WRITABLE_DEV_NODES
        .iter()
        .map(Path::new)
        .filter(|n| n.exists())
        .collect();
    assert_eq!(writable_dev, expected);
}

#[rstest]
#[case::libraries_in_order(
    "7f00-7f01 r-xp 00000000 08:01 1 /usr/lib64/libc.so.6\n\
     7f01-7f02 r-xp 00000000 08:01 2 /opt/krun/lib/libkrun.so.1.9.0\n\
     7f02-7f03 r--p 00000000 08:01 2 /opt/krun/lib/libkrun.so.1.9.0\n\
     7f03-7f04 r-xp 00000000 08:01 2 /opt/fw/libkrunfw.so\n",
    &["/usr/lib64", "/opt/krun/lib", "/opt/fw"]
)]
#[case::anonymous_and_special_mappings(
    "7f03-7f04 rw-p 00000000 00:00 0 [heap]\n7f04-7f05 rw-p 00000000 00:00 0\n",
    &[]
)]
#[case::files_that_are_no_libraries("7f04-7f05 r-xp 00000000 08:01 3 /tmp/data.bin\n", &[])]
#[case::a_library_in_the_root_directory("7f05-7f06 r-xp 00000000 08:01 4 /libroot.so\n", &[])]
#[case::a_relative_path("7f05-7f06 r-xp 00000000 08:01 4 lib/x.so\n", &[])]
fn library_directories_come_from_the_mapped_libraries(#[case] maps: &str, #[case] dirs: &[&str]) {
    let expected: Vec<PathBuf> = dirs.iter().map(PathBuf::from).collect();
    assert_eq!(library_dirs(maps), expected);
}

#[test]
fn a_library_outside_the_system_directories_gets_its_directory_read_only() {
    let dir = scratch("view-libs");
    let lib_dir = dir.path("opt/krun/lib");
    std::fs::create_dir_all(&lib_dir).unwrap();
    let maps = format!(
        "7f00-7f01 r-xp 00000000 08:01 1 /usr/lib64/libc.so.6\n\
         7f01-7f02 r-xp 00000000 08:01 2 {}/libkrun.so.1.9.0\n",
        lib_dir.display()
    );
    let plan = plan_for(&dir, &[], &maps).unwrap();
    let (flags, recursive) = bind_flags(&plan, lib_dir.to_str().unwrap());
    assert_ne!(flags & libc::MS_RDONLY, 0);
    assert!(!recursive);
    assert!(!plan.entries.iter().any(|e| e.at == Path::new("/usr/lib64")));
}

#[rstest]
#[case::under_the_root("/vm/root/x", "overlap")]
#[case::above_the_root("/vm", "overlap")]
#[case::in_usr("/usr/x", "overlaps /usr")]
#[case::above_a_system_path("/etc", "overlaps /etc/ld.so.cache")]
#[case::at_proc("/proc", "overlaps /proc")]
#[case::in_dev("/dev/x", "overlaps /dev")]
#[case::with_dot_dot("/vm/../etc", "'..'")]
#[case::relative("vm/x", "absolute")]
fn overlapping_or_reserved_locations_are_refused(#[case] at: &str, #[case] why: &str) {
    let dir = scratch("view-overlap");
    let error = plan_for(&dir, &[bind(dir.path("ro"), at, true)], "")
        .err()
        .unwrap_or_else(|| panic!("accepted a bind at {at}"))
        .to_string();
    assert!(error.contains(why), "{at}: {error}");
}

#[test]
fn two_binds_at_one_place_are_refused() {
    let dir = scratch("view-twice");
    let binds = [
        bind(dir.path("ro"), "/vm/a", true),
        bind(dir.path("rw"), "/vm/a", false),
    ];
    let error = plan_for(&dir, &binds, "").err().unwrap().to_string();
    assert!(error.contains("overlap"), "{error}");
}

#[test]
fn a_bind_of_nothing_or_of_no_program_is_refused() {
    let dir = scratch("view-missing");
    let error = plan_for(&dir, &[bind(dir.path("missing"), "/vm/m", true)], "")
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("VMM bind source"), "{error}");
    let error = ViewPlan::new(
        &dir.path("staging"),
        &dir.path("root"),
        false,
        Path::new("/vm/root"),
        &[],
        Path::new("/nonexistent/vmm"),
        "",
    )
    .err()
    .unwrap()
    .to_string();
    assert!(error.contains("VMM program /nonexistent/vmm"), "{error}");
}

#[test]
fn an_ordinary_bind_is_accepted() {
    let dir = scratch("view-ok");
    let plan = plan_for(&dir, &[bind(dir.path("ro"), "/vm/ro", true)], "").unwrap();
    assert!(plan.entries.iter().any(|e| e.at == Path::new("/vm/ro")));
    assert_eq!(
        plan.staging.as_bytes(),
        dir.path("staging").as_os_str().as_bytes()
    );
    assert_eq!(
        plan.proc_dir.as_bytes(),
        dir.path("staging/proc").as_os_str().as_bytes()
    );
}

#[test]
fn a_staging_directory_is_private_and_goes_with_the_sandbox_when_empty() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Scratch::new("view-staging");
    let staged = ViewDir::create_at(dir.path("views/agent")).unwrap();
    assert_eq!(staged.path(), dir.path("views/agent"));
    let mode = std::fs::metadata(staged.path())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, STAGING_DIR_MODE);
    drop(staged);
    assert!(!dir.path("views/agent").exists());
    assert_eq!(
        ViewDir::path_for("agent"),
        Path::new("/run/qontain/views/agent")
    );
    // Something left inside (a mount the sandbox never undid) stays.
    let staged = ViewDir::create_at(dir.path("views/busy")).unwrap();
    std::fs::write(dir.path("views/busy/x"), "").unwrap();
    drop(staged);
    assert!(dir.path("views/busy/x").exists());
}

#[test]
fn a_staging_directory_that_cannot_be_made_is_an_error() {
    let dir = Scratch::new("view-nostaging");
    std::fs::write(dir.path("file"), "").unwrap();
    let error = ViewDir::create_at(dir.path("file/agent"))
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("Failed to create"), "{error}");
}

/// A view of the planner's kinds of entries, all from `dir` (on a tmpfs in
/// the test's user namespace): binding host filesystems as the real plan
/// does would make each read-only remount wait for the host disk's
/// superblock lock.
fn tmpfs_view(dir: &Scratch) -> ViewPlan {
    let mut planner = Planner::default();
    planner
        .bind(
            &dir.path("sys"),
            Path::new("/usr"),
            true,
            true,
            libc::MS_RDONLY,
        )
        .unwrap();
    planner
        .symlink(Path::new("/lib"), Path::new("usr/lib"))
        .unwrap();
    planner
        .bind_with(
            Path::new("/dev/null"),
            Path::new("/dev/null"),
            false,
            false,
            DEV_NODE_FLAGS,
        )
        .unwrap();
    planner
        .bind(&dir.path("root"), Path::new("/vm/root"), true, true, 0)
        .unwrap();
    planner
        .bind(
            &dir.path("ro"),
            Path::new("/vm/ro"),
            true,
            false,
            libc::MS_RDONLY,
        )
        .unwrap();
    planner
        .bind(&dir.path("rw"), Path::new("/vm/rw"), true, true, 0)
        .unwrap();
    planner.check_disjoint().unwrap();
    ViewPlan {
        staging: c_path(&dir.path("staging")),
        proc_dir: c_path(&dir.path("staging/proc")),
        entries: planner.entries,
        program: PathBuf::from("/usr/bin/vmm"),
        writable: Vec::new(),
    }
}

/// Build the view in a user namespace, enter it as PID 1 of a new PID
/// namespace, and check what the VMM would see.
#[test]
fn inside_the_view_only_its_entries_exist_and_only_its_writable_ones_take_writes() {
    require_user_namespaces!();
    let dir = scratch("view-enter");
    std::fs::create_dir_all(dir.path("sys/lib")).unwrap();
    let plan = tmpfs_view(&dir);
    let [top, root, ro, rw, staging, sys, sys_lib] =
        ["", "root", "ro", "rw", "staging", "sys", "sys/lib"].map(|p| c_path(&dir.path(p)));
    let host_dir = c_path(&dir.0);
    let code = in_user_namespace(libc::CLONE_NEWNS | libc::CLONE_NEWPID, || {
        let tmpfs = mount(
            Some(c"tmpfs"),
            &top,
            Some(c"tmpfs"),
            0,
            None,
            Stage::MountTmp,
        );
        // SAFETY: every path is NUL-terminated.
        let made = tmpfs.is_ok()
            && [&root, &ro, &rw, &staging, &sys, &sys_lib]
                .iter()
                .all(|d| unsafe { libc::mkdir(d.as_ptr(), 0o755) } == 0);
        if !made || filesystem::make_mounts_private().is_err() {
            return 1;
        }
        if plan.mount_host_side().is_err() {
            return 2;
        }
        // SAFETY: the child makes only async-signal-safe calls and exits.
        match unsafe { libc::fork() } {
            0 => {
                if plan.enter().is_err() {
                    crate::child::exit_now(3);
                }
                let fails_with =
                    |ret: libc::c_int, errno: i32| ret < 0 && crate::child::errno() == errno;
                let mut link = [0u8; 16];
                // SAFETY: every path is NUL-terminated and `link` writable.
                let checks = unsafe {
                    let len =
                        libc::readlink(c"/lib".as_ptr(), link.as_mut_ptr().cast(), link.len());
                    [
                        fails_with(libc::mkdir(c"/x".as_ptr(), 0o755), libc::EROFS),
                        fails_with(libc::mkdir(c"/usr/x".as_ptr(), 0o755), libc::EROFS),
                        libc::access(c"/usr/lib".as_ptr(), libc::F_OK) == 0,
                        len > 0 && link[..len as usize] == *b"usr/lib",
                        fails_with(libc::mkdir(c"/vm/ro/x".as_ptr(), 0o755), libc::EROFS),
                        libc::mkdir(c"/vm/rw/x".as_ptr(), 0o755) == 0,
                        libc::mkdir(c"/vm/root/x".as_ptr(), 0o755) == 0,
                        libc::access(c"/dev/null".as_ptr(), libc::W_OK) == 0,
                        libc::access(c"/proc/self/status".as_ptr(), libc::F_OK) == 0,
                        libc::access(c"/etc".as_ptr(), libc::F_OK) != 0,
                        libc::access(host_dir.as_ptr(), libc::F_OK) != 0,
                    ]
                };
                crate::child::exit_now(match checks.iter().position(|held| !held) {
                    Some(i) => 10 + i as i32,
                    None => 0,
                })
            }
            pid if pid > 0 => wait(pid),
            _ => 4,
        }
    });
    assert_eq!(code, 0, "view check failed (see exit code)");
}

/// Build the view in a user namespace and check its entries through the
/// staging directory, before anything enters it.
#[test]
fn a_built_view_holds_its_entries_with_their_flags_and_nothing_else_takes_writes() {
    require_user_namespaces!();
    let dir = scratch("view-built");
    std::fs::create_dir_all(dir.path("sys/lib")).unwrap();
    let plan = tmpfs_view(&dir);
    let [top, root, ro, rw, staging, sys, sys_lib] =
        ["", "root", "ro", "rw", "staging", "sys", "sys/lib"].map(|p| c_path(&dir.path(p)));
    let [view_x, usr_x, usr_lib, lib, ro_x, rw_x, root_x, null] = [
        "staging/x",
        "staging/usr/x",
        "staging/usr/lib",
        "staging/lib",
        "staging/vm/ro/x",
        "staging/vm/rw/x",
        "staging/vm/root/x",
        "staging/dev/null",
    ]
    .map(|p| c_path(&dir.path(p)));
    let code = in_user_namespace(libc::CLONE_NEWNS, || {
        let tmpfs = mount(
            Some(c"tmpfs"),
            &top,
            Some(c"tmpfs"),
            0,
            None,
            Stage::MountTmp,
        );
        // SAFETY: every path is NUL-terminated.
        let made = tmpfs.is_ok()
            && [&root, &ro, &rw, &staging, &sys, &sys_lib]
                .iter()
                .all(|d| unsafe { libc::mkdir(d.as_ptr(), 0o755) } == 0);
        if !made || plan.mount_host_side().is_err() {
            return 1;
        }
        let fails_with = |ret: libc::c_int, errno: i32| ret < 0 && crate::child::errno() == errno;
        let mut link = [0u8; 16];
        let sealed = libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV | libc::ST_NOEXEC;
        // SAFETY: every path is NUL-terminated and the buffers writable.
        let checks = unsafe {
            let len = libc::readlink(lib.as_ptr(), link.as_mut_ptr().cast(), link.len());
            let mut stat: libc::statvfs = std::mem::zeroed();
            let flags = if libc::statvfs(staging.as_ptr(), &mut stat) == 0 {
                stat.f_flag
            } else {
                0
            };
            [
                fails_with(libc::mkdir(view_x.as_ptr(), 0o755), libc::EROFS),
                flags & sealed == sealed,
                fails_with(libc::mkdir(usr_x.as_ptr(), 0o755), libc::EROFS),
                libc::access(usr_lib.as_ptr(), libc::F_OK) == 0,
                len > 0 && link[..len as usize] == *b"usr/lib",
                fails_with(libc::mkdir(ro_x.as_ptr(), 0o755), libc::EROFS),
                libc::mkdir(rw_x.as_ptr(), 0o755) == 0,
                libc::mkdir(root_x.as_ptr(), 0o755) == 0,
                libc::access(null.as_ptr(), libc::W_OK) == 0,
            ]
        };
        match checks.iter().position(|held| !held) {
            Some(i) => 10 + i as i32,
            None => 0,
        }
    });
    assert_eq!(code, 0, "view check failed (see exit code)");
}
