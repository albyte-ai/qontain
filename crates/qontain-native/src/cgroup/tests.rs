use super::*;
use rstest::rstest;

/// A scratch directory of its own, removed afterwards.
struct Scratch(PathBuf);

static SCRATCH_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

impl Scratch {
    fn new(tag: &str) -> Self {
        let n = SCRATCH_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("qontain-cgroup-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    /// A directory laid out like a cgroup v2 hierarchy's root.
    fn hierarchy(tag: &str) -> Self {
        let scratch = Self::new(tag);
        fs::write(scratch.0.join("cgroup.controllers"), "cpu io memory pids").unwrap();
        scratch
    }

    fn read(&self, path: &str) -> String {
        fs::read_to_string(self.0.join(path)).unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const DISK: BlockDevice = BlockDevice {
    major: 259,
    minor: 0,
};

fn limits(io_devices: Vec<BlockDevice>) -> CgroupLimits {
    CgroupLimits {
        memory_bytes: 1000,
        cpu_quota_us: 50_000,
        cpu_period_us: CPU_PERIOD_US,
        pids_max: 64,
        io_max_read_bps: Some(10),
        io_max_write_bps: None,
        io_devices,
    }
}

#[rstest]
#[case::half_a_cpu(500, 50_000)]
#[case::one_cpu(1000, 100_000)]
#[case::several_cpus(2500, 250_000)]
#[case::the_kernels_minimum(5, MIN_CPU_QUOTA_US)]
#[case::nothing(0, MIN_CPU_QUOTA_US)]
fn a_cpu_share_is_its_millicores_of_the_period(#[case] millicores: u32, #[case] quota: u64) {
    assert_eq!(cpu_quota_us(millicores, CPU_PERIOD_US), quota);
}

#[rstest]
#[case::read_only(Some(10), None, "259:0 rbps=10 wbps=max")]
#[case::write_only(None, Some(20), "259:0 rbps=max wbps=20")]
#[case::both(Some(10), Some(20), "259:0 rbps=10 wbps=20")]
fn an_io_limit_names_one_device(
    #[case] read: Option<u64>,
    #[case] write: Option<u64>,
    #[case] line: &str,
) {
    assert_eq!(DISK.io_max_line(read, write), line);
}

#[test]
fn memory_is_throttled_before_the_limit() {
    assert_eq!(memory_high(1000), 900);
    assert_eq!(memory_high(128 << 20), (128 << 20) / 100 * 90);
}

fn files(settings: &[(&str, String)]) -> Vec<String> {
    settings
        .iter()
        .map(|(file, value)| format!("{file}={value}"))
        .collect()
}

#[test]
fn limits_are_written_memory_first_and_io_once_per_device() {
    let other = BlockDevice { major: 8, minor: 0 };
    let settings = limit_settings(&limits(vec![DISK, other]), true, true);
    assert_eq!(
        files(&settings),
        [
            "memory.max=1000",
            "memory.high=900",
            "memory.swap.max=0",
            "cpu.max=50000 100000",
            "pids.max=64",
            "io.max=259:0 rbps=10 wbps=max",
            "io.max=8:0 rbps=10 wbps=max",
        ]
    );
}

#[rstest]
#[case::without_swap_accounting(false, true, 4 + 1)]
#[case::without_the_io_controller(true, false, 5)]
fn limits_the_kernel_cannot_take_are_left_out(
    #[case] swap_accounted: bool,
    #[case] io_enabled: bool,
    #[case] count: usize,
) {
    let settings = limit_settings(&limits(vec![DISK]), swap_accounted, io_enabled);
    assert_eq!(settings.len(), count);
    assert_eq!(
        settings.iter().any(|(f, _)| *f == "memory.swap.max"),
        swap_accounted
    );
    assert_eq!(settings.iter().any(|(f, _)| *f == "io.max"), io_enabled);
}

#[test]
fn no_io_limit_writes_no_io_max() {
    let unlimited = CgroupLimits {
        io_max_read_bps: None,
        ..limits(vec![DISK])
    };
    let settings = limit_settings(&unlimited, false, true);
    assert!(!settings.iter().any(|(f, _)| *f == "io.max"));
}

#[test]
fn a_cgroup_gets_its_limits_before_anything_joins_and_goes_when_dropped() {
    let root = Scratch::hierarchy("create");
    let cgroup = Cgroup::create_in(&root.0, "agent", &limits(vec![DISK])).unwrap();
    assert_eq!(cgroup.path(), root.0.join("qontain/agent"));
    // The last of the controllers enabled for the agents' groups.
    assert_eq!(root.read("qontain/cgroup.subtree_control"), "+io");
    for (file, value) in [
        ("memory.max", "1000"),
        ("memory.high", "900"),
        ("cpu.max", "50000 100000"),
        ("pids.max", "64"),
        ("io.max", "259:0 rbps=10 wbps=max"),
    ] {
        assert_eq!(root.read(&format!("qontain/agent/{file}")), value, "{file}");
    }
    // This fake hierarchy has no swap accounting.
    assert!(!root.0.join("qontain/agent/memory.swap.max").exists());
    assert!(
        !root.0.join("qontain/agent/cgroup.procs").exists(),
        "a process joined"
    );
    cgroup.add_process(4242).unwrap();
    assert_eq!(root.read("qontain/agent/cgroup.procs"), "4242");
    // The kernel removes interface files with the group; here they must
    // go first.
    for entry in fs::read_dir(cgroup.path()).unwrap() {
        fs::remove_file(entry.unwrap().path()).unwrap();
    }
    let path = cgroup.path().to_path_buf();
    drop(cgroup);
    assert!(!path.exists(), "cgroup left behind");
}

#[test]
fn an_empty_leftover_of_a_dead_run_is_replaced() {
    let root = Scratch::hierarchy("stale");
    fs::create_dir_all(root.0.join("qontain/agent")).unwrap();
    let cgroup = Cgroup::create_in(&root.0, "agent", &limits(vec![])).unwrap();
    assert_eq!(root.read("qontain/agent/pids.max"), "64");
    // Its interface files are this fake's, not the kernel's: keep Drop
    // from retrying to remove a directory that is not empty.
    std::mem::forget(cgroup);
}

#[test]
fn without_the_unified_hierarchy_nothing_is_created() {
    let root = Scratch::new("v1");
    let error = Cgroup::create_in(&root.0, "agent", &limits(vec![]))
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("cgroup v2 not found"), "{error}");
    assert!(!root.0.join(QONTAIN_CGROUP).exists());
}

#[test]
fn controllers_that_cannot_be_enabled_refuse_the_start() {
    let root = Scratch::hierarchy("controllers");
    fs::create_dir_all(root.0.join("qontain/cgroup.subtree_control")).unwrap();
    let error = Cgroup::create_in(&root.0, "agent", &limits(vec![]))
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("Failed to enable cpu controller"), "{error}");
}

#[test]
fn a_group_that_cannot_be_created_refuses_the_start() {
    let root = Scratch::hierarchy("unwritable");
    let parent = root.0.join(QONTAIN_CGROUP);
    fs::create_dir_all(&parent).unwrap();
    // A file where the group's directory goes.
    fs::write(parent.join("agent"), "").unwrap();
    let error = Cgroup::create_in(&root.0, "agent", &limits(vec![]))
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("Failed to create cgroup"), "{error}");
}

#[rstest]
#[case::empty("")]
#[case::dot_dot("..")]
#[case::a_path("../escape")]
#[case::nested("a/b")]
fn cgroup_names_cannot_escape_the_qontain_group(#[case] name: &str) {
    let root = Scratch::hierarchy("names");
    let error = Cgroup::create_in(&root.0, name, &limits(vec![]))
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("invalid sandbox name"), "{error}");
    assert!(!root.0.join(QONTAIN_CGROUP).exists());
}

#[test]
fn on_the_host_a_cgroup_is_only_created_in_the_unified_hierarchy() {
    let result = Cgroup::create("qontain-unit-test-never-created", &limits(vec![]));
    if Path::new(CGROUP_ROOT).join("cgroup.controllers").exists() {
        return; // A v2 host: creating needs root, which the root suites test.
    }
    let error = result.err().unwrap().to_string();
    assert!(
        error.contains("cgroup v2 not found at /sys/fs/cgroup"),
        "{error}"
    );
}

/// Fork a process that waits to be killed.
fn sleeper() -> libc::pid_t {
    // SAFETY: the child only waits for a signal.
    match unsafe { libc::fork() } {
        0 => loop {
            // SAFETY: pause takes no arguments.
            unsafe { libc::pause() };
        },
        pid => pid,
    }
}

fn exit_status(pid: libc::pid_t) -> i32 {
    let mut status = 0;
    // SAFETY: waits for a child of this process.
    unsafe { libc::waitpid(pid, &mut status, 0) };
    crate::child::exit_code(status)
}

#[test]
fn without_cgroup_kill_each_member_is_killed() {
    // No cgroup.kill: a kernel before 5.14.
    let group = Scratch::new("kill");
    let pid = sleeper();
    fs::write(
        group.0.join("cgroup.procs"),
        format!("{pid}\n\nnot-a-pid\n"),
    )
    .unwrap();
    kill_all_in(&group.0);
    assert_eq!(exit_status(pid), 128 + libc::SIGKILL);
}

#[test]
fn with_cgroup_kill_the_kernel_kills_the_members() {
    let group = Scratch::new("kill-file");
    fs::write(group.0.join("cgroup.kill"), "").unwrap();
    kill_all_in(&group.0);
    assert_eq!(group.read("cgroup.kill"), "1");
    // Neither a kill file nor members: nothing to do, and nothing fails.
    let gone = group.0.join("gone");
    kill_all_in(&gone);
}

#[test]
fn a_cgroup_whose_processes_never_leave_is_reported_not_waited_for_forever() {
    let group = Scratch::new("busy");
    let path = group.0.join("agent");
    fs::create_dir(&path).unwrap();
    fs::write(path.join("member"), "").unwrap();
    let started = std::time::Instant::now();
    drop(Cgroup { path: path.clone() });
    assert!(path.exists());
    assert!(started.elapsed() >= REMOVE_RETRY_DELAY * (REMOVE_RETRIES - 1));
}

/// A sysfs block tree in which `path`'s device is `entry`.
fn sysfs_with(scratch: &Scratch, path: &Path, entry: impl FnOnce(&Path, &Path)) -> PathBuf {
    let dev = fs::metadata(path).unwrap().dev();
    let block = scratch.0.join("dev/block");
    fs::create_dir_all(&block).unwrap();
    entry(
        &block.join(format!("{}:{}", libc::major(dev), libc::minor(dev))),
        &scratch.0,
    );
    block
}

#[test]
fn a_whole_disk_backs_itself() {
    let scratch = Scratch::new("disk");
    let block = sysfs_with(&scratch, &scratch.0, |entry, _| {
        fs::create_dir(entry).unwrap()
    });
    let dev = fs::metadata(&scratch.0).unwrap().dev();
    assert_eq!(
        BlockDevice::backing_in(&block, &scratch.0),
        Some(BlockDevice {
            major: libc::major(dev),
            minor: libc::minor(dev)
        })
    );
}

#[test]
fn a_partition_maps_to_its_whole_disk() {
    let scratch = Scratch::new("partition");
    let block = sysfs_with(&scratch, &scratch.0, |entry, sys| {
        let part = sys.join("devices/nvme0n1/nvme0n1p1");
        fs::create_dir_all(&part).unwrap();
        fs::write(part.join("partition"), "1").unwrap();
        fs::write(sys.join("devices/nvme0n1/dev"), "259:0\n").unwrap();
        std::os::unix::fs::symlink(&part, entry).unwrap();
    });
    assert_eq!(BlockDevice::backing_in(&block, &scratch.0), Some(DISK));
}

#[rstest]
#[case::unreadable_disk_number("259")]
#[case::not_a_number("x:0")]
fn a_disk_whose_number_cannot_be_read_backs_nothing(#[case] dev: &str) {
    let scratch = Scratch::new("bad-dev");
    let block = sysfs_with(&scratch, &scratch.0, |entry, sys| {
        let part = sys.join("devices/sda/sda1");
        fs::create_dir_all(&part).unwrap();
        fs::write(part.join("partition"), "1").unwrap();
        fs::write(sys.join("devices/sda/dev"), dev).unwrap();
        std::os::unix::fs::symlink(&part, entry).unwrap();
    });
    assert_eq!(BlockDevice::backing_in(&block, &scratch.0), None);
}

#[test]
fn filesystems_without_a_block_device_have_no_backing_device() {
    let scratch = Scratch::new("nodev");
    let block = scratch.0.join("dev/block");
    fs::create_dir_all(&block).unwrap();
    assert_eq!(BlockDevice::backing_in(&block, &scratch.0), None);
    assert_eq!(BlockDevice::backing(Path::new("/proc")), None);
    assert_eq!(BlockDevice::backing(Path::new("/nonexistent/x")), None);
}

#[test]
fn what_backs_the_host_root_is_never_a_partition() {
    // io.max rejects partitions.
    if let Some(device) = BlockDevice::backing(Path::new("/")) {
        let sys = format!("{SYS_DEV_BLOCK}/{}:{}", device.major, device.minor);
        assert!(!Path::new(&sys).join("partition").exists(), "{sys}");
    }
}

#[test]
fn an_agent_reads_at_most_100_mib_and_writes_50_mib_per_second_per_disk() {
    assert_eq!(DEFAULT_IO_READ_BPS, 100 << 20);
    assert_eq!(DEFAULT_IO_WRITE_BPS, 50 << 20);
}

#[rstest]
#[case::limits_without_the_controller(Some(10), false, true)]
#[case::limits_with_the_controller(Some(10), true, false)]
#[case::no_limits_without_the_controller(None, false, false)]
#[case::no_limits_with_the_controller(None, true, false)]
fn io_limits_the_hierarchy_cannot_apply_are_reported(
    #[case] read: Option<u64>,
    #[case] io_enabled: bool,
    #[case] unthrottled: bool,
) {
    let limits = CgroupLimits {
        io_max_read_bps: read,
        ..limits(vec![DISK])
    };
    assert_eq!(io_unthrottled(&limits, io_enabled), unthrottled);
}

#[test]
fn a_cgroup_already_gone_is_dropped_at_once() {
    let scratch = Scratch::new("gone");
    let started = std::time::Instant::now();
    drop(Cgroup {
        path: scratch.0.join("never-created"),
    });
    assert!(started.elapsed() < REMOVE_RETRY_DELAY * REMOVE_RETRIES / 2);
}

#[test]
fn the_hosts_block_devices_are_read_from_sysfs() {
    for path in [Path::new("/"), Path::new("/proc")] {
        assert_eq!(
            BlockDevice::backing(path),
            BlockDevice::backing_in(Path::new(SYS_DEV_BLOCK), path)
        );
    }
}
