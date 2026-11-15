//! Agent cgroups (`src/cgroup.rs`) against the kernel. Needs root and
//! cgroup v2, so it skips otherwise; where it must run, a skip is a
//! failure:
//!
//!   sudo -E env PATH=$PATH QONTAIN_REQUIRE_PRIVILEGED_TESTS=1 \
//!     cargo test -p qontain-native --test cgroup

#![cfg(target_os = "linux")]

use qontain_native::cgroup::{self, Cgroup, CgroupLimits};

const MEMORY_BYTES: u64 = 128 * 1024 * 1024;

fn privileged() -> bool {
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    let ok = root && std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
    if !ok {
        qontain_native::skip_privileged_test("needs root and cgroup v2");
    }
    ok
}

#[test]
fn the_limits_the_kernel_holds_are_the_ones_asked_for() {
    if !privileged() {
        return;
    }
    let limits = CgroupLimits {
        memory_bytes: MEMORY_BYTES,
        cpu_quota_us: cgroup::cpu_quota_us(500, cgroup::CPU_PERIOD_US),
        cpu_period_us: cgroup::CPU_PERIOD_US,
        pids_max: 32,
        io_max_read_bps: None,
        io_max_write_bps: None,
        io_devices: vec![],
    };
    let group = Cgroup::create(&format!("limits-test-{}", std::process::id()), &limits).unwrap();
    let read = |file: &str| {
        std::fs::read_to_string(group.path().join(file))
            .unwrap()
            .trim()
            .to_string()
    };
    assert_eq!(read("cpu.max"), "50000 100000");
    assert_eq!(read("memory.max"), MEMORY_BYTES.to_string());
    assert!(read("memory.high").parse::<u64>().unwrap() < MEMORY_BYTES);
    assert_eq!(read("pids.max"), "32");
    if group.path().join("memory.swap.max").exists() {
        assert_eq!(read("memory.swap.max"), "0");
    }
    let path = group.path().to_path_buf();
    drop(group);
    assert!(!path.exists(), "cgroup not removed");
}
