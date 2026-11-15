//! Helpers the integration tests share. Each test binary uses some of them.
#![allow(dead_code)]

use std::path::Path;
use std::process::Command;

/// Whether this host can run sandboxes (root and cgroup v2, and iptables
/// when `with_iptables`). When it cannot, the test is reported skipped,
/// or fails where QONTAIN_REQUIRE_PRIVILEGED_TESTS=1.
pub fn privileged(with_iptables: bool) -> bool {
    // SAFETY: geteuid takes no arguments and cannot fail.
    let root = unsafe { libc::geteuid() } == 0;
    let cgroup_v2 = Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
    let iptables = !with_iptables
        || Command::new("iptables")
            .arg("-S")
            .output()
            .is_ok_and(|o| o.status.success());
    let ok = root && cgroup_v2 && iptables;
    if !ok {
        let needs = if with_iptables {
            "needs root, cgroup v2 and iptables"
        } else {
            "needs root and cgroup v2"
        };
        qontain_native::skip_privileged_test(needs);
    }
    ok
}

/// The value of `key` in a /proc/<pid>/status listing.
pub fn status_field<'a>(status: &'a str, key: &str) -> &'a str {
    status
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
        .map(str::trim)
        .unwrap_or_else(|| panic!("{key} missing from:\n{status}"))
}
