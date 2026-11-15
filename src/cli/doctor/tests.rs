use super::*;

#[test]
fn the_report_shows_fixes_and_counts() {
    let text = render(&[
        ok("cgroup v2"),
        warn("ip6tables is not installed", "install it"),
        fail("iptables is not installed", "install iptables"),
    ]);
    assert_eq!(
        text,
        "ok   cgroup v2\n\
         warn ip6tables is not installed\n     install it\n\
         FAIL iptables is not installed\n     install iptables\n\
         \n1 ok, 1 warning(s), 1 failure(s)\n"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn cgroup_v1_and_disabled_user_namespaces_fail() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(cgroup_v2(dir.path()).status, Status::Fail);
    std::fs::write(dir.path().join("cgroup.controllers"), "cpu memory").unwrap();
    assert_eq!(cgroup_v2(dir.path()).status, Status::Ok);
    assert_eq!(user_namespaces(Some("0\n".into())).status, Status::Fail);
    assert_eq!(user_namespaces(Some("15000\n".into())).status, Status::Ok);
    assert_eq!(user_namespaces(Some("x".into())).status, Status::Warn);
}

#[test]
fn every_check_that_is_not_ok_says_what_to_do() {
    for check in checks() {
        assert_eq!(check.fix.is_some(), check.status != Status::Ok, "{check:?}");
    }
}
