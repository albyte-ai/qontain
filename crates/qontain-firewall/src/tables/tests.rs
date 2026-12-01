use super::*;
use rstest::rstest;
use std::os::unix::fs::PermissionsExt;

// SAFETY: geteuid(2) takes no arguments and cannot fail, so every call is sound.
unsafe extern "C" {
    safe fn geteuid() -> u32;
}

fn is_root() -> bool {
    geteuid() == 0
}

/// Without root iptables cannot take its lock or read the tables: the
/// failure must come back as an error naming the tool, never as an empty
/// listing (which would read as "every rule is gone") or a success.
#[test]
fn without_root_listing_and_changing_tables_fail_with_the_tools_error() {
    if is_root() {
        eprintln!("SKIP: running as root, where iptables succeeds");
        return;
    }
    for family in [Family::V4, Family::V6] {
        let tool = family.tool();
        let Err(listed) = System.list(family, "filter") else {
            panic!("{tool} listed the tables without root");
        };
        let applied = System
            .apply(
                family,
                &["-t".into(), "filter".into(), "-N".into(), "X".into()],
            )
            .unwrap_err();
        for error in [listed.to_string(), applied.to_string()] {
            assert!(error.contains(tool), "{error}");
        }
    }
}

#[rstest]
#[case::nf_tables("iptables v1.8.7 (nf_tables)\n", &["-w", "10"])]
#[case::legacy("iptables v1.8.10 (legacy)\n", &["-w", "10"])]
#[case::the_first_bounded_release("ip6tables v1.6.0\n", &["-w", "10"])]
#[case::a_release_whose_wait_takes_no_seconds("iptables v1.4.21\n", &["-w"])]
#[case::no_version("", &["-w"])]
#[case::an_unreadable_version("iptables vX.Y\n", &["-w"])]
#[case::a_version_without_a_minor("iptables v2\n", &["-w"])]
fn the_lock_wait_is_bounded_only_where_the_release_takes_seconds(
    #[case] version: &str,
    #[case] expected: &[&str],
) {
    assert_eq!(lock_wait_for(version), expected);
}

#[rstest]
#[case::a_bounded_release("iptables v1.8.7 (nf_tables)", &["-w", "10"])]
#[case::an_older_release("iptables v1.4.7", &["-w"])]
fn the_lock_wait_is_detected_from_the_tools_version(
    #[case] version: &str,
    #[case] expected: &[&str],
) {
    let dir = tempfile::tempdir().unwrap();
    let tool = dir.path().join("iptables");
    std::fs::write(&tool, format!("#!/bin/sh\necho '{version}'\n")).unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(detect_lock_wait(tool.to_str().unwrap()), expected);
}

#[test]
fn a_tool_that_cannot_run_waits_as_before() {
    assert_eq!(detect_lock_wait("/nonexistent/iptables"), ["-w"]);
}

#[test]
fn each_tool_waits_for_the_lock_as_its_version_allows() {
    for family in [Family::V4, Family::V6] {
        assert_eq!(lock_wait(family), detect_lock_wait(family.tool()));
        assert_eq!(lock_wait(family)[0], "-w");
    }
}
