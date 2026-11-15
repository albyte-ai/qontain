use super::*;
use rstest::rstest;

fn image() -> tempfile::TempDir {
    crate::runtime::testing::trace_everything();
    let image = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(image.path().join("etc")).unwrap();
    std::fs::write(image.path().join("etc/os-release"), "ID=test\n").unwrap();
    image
}

#[test]
fn the_agent_root_is_not_the_image_cache() {
    let image = image();
    let run = tempfile::tempdir().unwrap();
    let root = AgentRoot::prepare(image.path(), &run.path().join("worker")).unwrap();
    assert_ne!(root.path(), image.path());
    assert!(root.path().starts_with(run.path()));
    assert_eq!(
        std::fs::read_to_string(root.path().join("etc/os-release")).unwrap(),
        "ID=test\n"
    );

    // What the agent writes stays in its own root.
    std::fs::write(root.path().join("etc/os-release"), "ID=evil\n").unwrap();
    std::fs::write(root.path().join(".qontain-guest"), "helper").unwrap();
    assert_eq!(
        std::fs::read_to_string(image.path().join("etc/os-release")).unwrap(),
        "ID=test\n"
    );
    assert!(!image.path().join(".qontain-guest").exists());

    let path = root.path().to_path_buf();
    drop(root);
    assert!(!path.exists(), "agent root left behind");
    assert!(image.path().join("etc/os-release").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn without_privilege_the_image_is_copied_and_no_overlay_dirs_are_left() {
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let image = image();
    let run = tempfile::tempdir().unwrap();
    let root = AgentRoot::prepare(image.path(), run.path()).unwrap();
    assert_eq!(root.kind(), RootKind::Copy);
    assert!(!run.path().join(UPPER_DIR).exists());
    assert!(!run.path().join(WORK_DIR).exists());
}

#[test]
fn a_root_left_by_a_dead_agent_is_replaced() {
    let image = image();
    let run = tempfile::tempdir().unwrap();
    let stale = run.path().join(ROOTFS_DIR).join("stale");
    std::fs::create_dir_all(stale.parent().unwrap()).unwrap();
    std::fs::write(&stale, "left over").unwrap();
    let root = AgentRoot::prepare(image.path(), run.path()).unwrap();
    assert!(!stale.exists());
    assert!(root.path().join("etc/os-release").exists());
}

#[rstest]
#[case::run_dir_inside_the_cache(true)]
#[case::cache_inside_the_run_dir(false)]
fn a_root_that_overlaps_the_image_cache_is_refused(#[case] run_inside_image: bool) {
    let outer = image();
    let (image, run) = if run_inside_image {
        (outer.path().to_path_buf(), outer.path().join("run/x"))
    } else {
        (outer.path().join("etc"), outer.path().to_path_buf())
    };
    let err = AgentRoot::prepare(&image, &run).unwrap_err();
    assert!(
        err.to_string().contains("overlaps the image cache"),
        "{err}"
    );
    assert!(
        outer.path().join("etc/os-release").exists(),
        "the cache was touched"
    );
}

#[test]
fn an_image_that_cannot_be_copied_fails_the_root() {
    let run = tempfile::tempdir().unwrap();
    let missing = run.path().join("missing-image");
    let err = AgentRoot::prepare(&missing, &run.path().join("worker")).unwrap_err();
    assert!(err.to_string().contains("cannot copy"), "{err}");
}

#[test]
fn a_run_dir_cannot_hold_a_root_where_a_file_is() {
    let image = image();
    let run = tempfile::tempdir().unwrap();
    let blocked = run.path().join("file");
    std::fs::write(&blocked, "").unwrap();
    let err = AgentRoot::prepare(image.path(), &blocked).unwrap_err();
    assert!(format!("{err:#}").contains("cannot create"), "{err:#}");
}

#[test]
fn a_dead_agents_run_dir_is_removed_whole() {
    let run = tempfile::tempdir().unwrap();
    let dir = run.path().join("dead");
    std::fs::create_dir_all(dir.join(ROOTFS_DIR).join("etc")).unwrap();
    std::fs::write(dir.join(UPPER_DIR), "a file where a directory was").unwrap();
    std::fs::create_dir_all(dir.join("vsock")).unwrap();
    remove_run_dir(&dir);
    assert!(!dir.exists());
}

#[rstest]
#[case::the_run_dir("/home/u/.qontain/run/a", true)]
#[case::another_run_dir("/home/u/.qontain/run/b", false)]
#[case::an_escaped_space("/home/u/with space", true)]
#[case::an_escaped_tab("/home/u/tab\there", true)]
fn mount_points_below_a_directory_are_found(#[case] path: &str, #[case] mounted: bool) {
    let info = "36 35 98:0 / /home/u/.qontain/run/a/rootfs rw - overlay overlay rw\n\
                37 35 98:0 / /home/u/with\\040space rw - ext4 /dev/x rw\n\
                38 35 98:0 / /home/u/tab\\011here/x rw - ext4 /dev/y rw\n\
                short line\n";
    assert_eq!(mounts_under(info, Path::new(path)), mounted);
}

#[rstest]
#[case::space("a\\040b", "a b")]
#[case::tab("a\\011b", "a\tb")]
#[case::newline("a\\012b", "a\nb")]
#[case::backslash("a\\134b", "a\\b")]
#[case::plain("/plain/path", "/plain/path")]
fn mountinfo_escapes_are_undone(#[case] field: &str, #[case] path: &str) {
    assert_eq!(unescape_mountinfo(field), path);
}

#[cfg(target_os = "linux")]
#[test]
fn the_hosts_own_mounts_are_seen() {
    assert!(has_mounts_under(Path::new("/")));
    let dir = tempfile::tempdir().unwrap();
    assert!(!has_mounts_under(&dir.path().join("nothing-mounted")));
}
