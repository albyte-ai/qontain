#![cfg(target_os = "linux")]

use qontain_native::cgroup::{self, Cgroup, CgroupLimits};
use qontain_native::{NativeContainer, NativeContainerConfig, SandboxOptions};

fn config(name: &str) -> NativeContainerConfig {
    NativeContainerConfig {
        name: name.into(),
        root_path: "/nonexistent-rootfs".into(),
        entrypoint: "/bin/true".into(),
        args: vec![],
        env: vec![],
        workdir: "/".into(),
        memory_bytes: 64 * 1024 * 1024,
        cpu_millicores: 500,
        pids_max: 64,
        ports: vec![],
        volumes: vec![],
        allowed_outbound: vec![],
        broker_port: None,
        vmm: None,
    }
}

fn start_error(config: &NativeContainerConfig, options: &SandboxOptions) -> String {
    match NativeContainer::start_with(config, options) {
        Ok(_) => panic!("{} started", config.name),
        Err(e) => e.to_string(),
    }
}

/// Bad configuration is refused before anything on the host changes, so
/// these need no privileges.
#[test]
fn invalid_configs_are_rejected_before_touching_the_host() {
    let defaults = SandboxOptions::default();
    assert!(start_error(&config("../escape"), &defaults).contains("invalid sandbox name"));

    let mut volume = config("vol");
    volume.volumes = vec![("/tmp".into(), "/data/../../etc".into(), false)];
    assert!(start_error(&volume, &defaults).contains(".."));

    let mut relative = config("rel");
    relative.volumes = vec![("/tmp".into(), "data".into(), true)];
    assert!(start_error(&relative, &defaults).contains("absolute"));

    let mut hostname = config("host");
    hostname.allowed_outbound = vec!["api.anthropic.com".into()];
    assert!(start_error(&hostname, &defaults).contains("broker"));

    let mut nul = config("nul");
    nul.env = vec!["A=\0".into()];
    assert!(start_error(&nul, &defaults).contains("NUL"));

    let big_uid = SandboxOptions {
        uid: 70_000,
        ..SandboxOptions::default()
    };
    assert!(start_error(&config("uid"), &big_uid).contains("below"));
}

#[test]
fn cpu_quota_is_a_share_of_the_period() {
    // 500 millicores = half a CPU = 50ms of every 100ms.
    assert_eq!(cgroup::cpu_quota_us(500, cgroup::CPU_PERIOD_US), 50_000);
    assert_eq!(cgroup::cpu_quota_us(2000, cgroup::CPU_PERIOD_US), 200_000);
}

#[test]
fn cleanup_orphaned_veth_is_safe_noop_when_absent() {
    // No qvh-<name> link exists for this random name -> returns false,
    // never errors. (Creating a real veth needs CAP_NET_ADMIN; the
    // absent-link path is what runs during reconcile on a clean host.)
    assert!(!qontain_native::cleanup_orphaned_veth(
        "nonexistent-agent-xyz"
    ));
}

/// Root-gated: the limits the kernel holds are the ones asked for.
#[test]
fn cgroup_limits_read_back_from_the_kernel() {
    if unsafe { libc::geteuid() } != 0
        || !std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists()
    {
        qontain_native::skip_privileged_test("needs root and cgroup v2");
        return;
    }
    let limits = CgroupLimits {
        memory_bytes: 128 * 1024 * 1024,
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
    assert_eq!(read("memory.max"), (128 * 1024 * 1024).to_string());
    assert!(read("memory.high").parse::<u64>().unwrap() < 128 * 1024 * 1024);
    assert_eq!(read("pids.max"), "32");
    if group.path().join("memory.swap.max").exists() {
        assert_eq!(read("memory.swap.max"), "0");
    }
    let path = group.path().to_path_buf();
    drop(group);
    assert!(!path.exists(), "cgroup not removed");
}
