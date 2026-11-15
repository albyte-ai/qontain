use super::*;
use rstest::rstest;
use std::time::{Duration, Instant};

const SLOT_BASE: u32 = ID_MAP_BASE + ID_MAP_SIZE;
const LEASE_BASE: u32 = ID_MAP_BASE + (LEASE_FIRST_RANGE + 1) * ID_MAP_SIZE;

/// A directory of its own for lease files, removed afterwards.
struct LeaseDir(std::path::PathBuf);

impl LeaseDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("qontain-lease-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Self(dir)
    }
}

impl Drop for LeaseDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Fork, run `child` (async-signal-safe calls only) and return its exit
/// status.
fn in_child(child: impl FnOnce() -> i32) -> i32 {
    // SAFETY: the child only runs `child`, which makes async-signal-safe
    // calls, and then exits.
    match unsafe { libc::fork() } {
        0 => child::exit_now(child()),
        pid if pid > 0 => {
            let mut status = 0;
            // SAFETY: waits for the child just forked.
            unsafe { libc::waitpid(pid, &mut status, 0) };
            child::exit_code(status)
        }
        _ => panic!("fork failed: {}", std::io::Error::last_os_error()),
    }
}

#[rstest]
#[case::slot_root(IdMap::for_slot(1), 0, Some(SLOT_BASE))]
#[case::slot_workload(IdMap::for_slot(1), DEFAULT_WORKLOAD_ID, Some(SLOT_BASE + 1000))]
#[case::slot_last_id(IdMap::for_slot(1), ID_MAP_SIZE - 1, Some(SLOT_BASE + ID_MAP_SIZE - 1))]
#[case::slot_past_its_range(IdMap::for_slot(1), ID_MAP_SIZE, None)]
#[case::next_slot(IdMap::for_slot(2), 0, Some(SLOT_BASE + ID_MAP_SIZE))]
#[case::last_slot(IdMap::for_slot(u8::MAX), ID_MAP_SIZE - 1, Some(ID_MAP_BASE + 256 * ID_MAP_SIZE - 1))]
#[case::first_lease(IdMap::for_lease(1), 0, Some(LEASE_BASE))]
#[case::lease_workload(IdMap::for_lease(1), DEFAULT_WORKLOAD_ID, Some(LEASE_BASE + 1000))]
#[case::last_lease(IdMap::for_lease(u8::MAX), ID_MAP_SIZE - 1, Some(ID_MAP_BASE + 512 * ID_MAP_SIZE - 1))]
#[case::lease_past_its_range(IdMap::for_lease(1), u32::MAX, None)]
fn container_ids_map_to_the_sandboxes_own_host_range(
    #[case] map: IdMap,
    #[case] container_id: u32,
    #[case] host_id: Option<u32>,
) {
    assert_eq!(map.host_id(container_id), host_id);
}

#[test]
fn every_range_is_disjoint_from_every_other_and_from_login_users() {
    let ranges: Vec<IdMap> = (0..=u8::MAX)
        .map(IdMap::for_slot)
        .chain((0..=u8::MAX).map(IdMap::for_lease))
        .collect();
    let mut bases: Vec<u32> = ranges.iter().map(|r| r.host_id(0).unwrap()).collect();
    bases.sort_unstable();
    bases.dedup();
    assert_eq!(bases.len(), ranges.len(), "two ranges share a base");
    for pair in bases.windows(2) {
        assert!(pair[1] - pair[0] >= ID_MAP_SIZE, "ranges overlap");
    }
    assert!(bases[0] >= ID_MAP_BASE);
    let top = ranges
        .iter()
        .filter_map(|r| r.host_id(ID_MAP_SIZE - 1))
        .max();
    assert!(
        top.unwrap() < u32::MAX - 1,
        "the ids -1 and -2 mean 'unset'"
    );
}

#[test]
fn a_map_covers_every_container_id_with_one_line() {
    assert_eq!(
        IdMap::for_slot(2).map_line(),
        format!("0 {} 65536\n", SLOT_BASE + ID_MAP_SIZE)
    );
}

#[test]
fn maps_of_a_process_that_does_not_exist_cannot_be_written() {
    let error = IdMap::for_slot(1).write(i32::MAX).unwrap_err().to_string();
    assert!(error.contains("uid_map for PID 2147483647"), "{error}");
}

#[test]
fn a_held_lease_is_never_handed_out_twice() {
    let dir = LeaseDir::new("twice");
    let a = IdLease::acquire_in(&dir.0).unwrap();
    let b = IdLease::acquire_in(&dir.0).unwrap();
    assert_eq!(a.id_map(), IdMap::for_lease(1));
    assert_eq!(b.id_map(), IdMap::for_lease(2));
    let freed = a.id_map();
    drop(a);
    // A process another test forks shares the lock until it execs.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let c = IdLease::acquire_in(&dir.0).unwrap();
        if c.id_map() == freed {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "a dropped lease is never free again"
        );
        drop(c);
        std::thread::yield_now();
    }
}

#[test]
fn leases_run_out_rather_than_being_shared() {
    let dir = LeaseDir::new("exhausted");
    let held: Vec<IdLease> = LEASES
        .map(|_| IdLease::acquire_in(&dir.0).unwrap())
        .collect();
    assert_eq!(
        held.last().unwrap().id_map(),
        IdMap::for_lease(*LEASES.end())
    );
    let error = IdLease::acquire_in(&dir.0).err().unwrap().to_string();
    assert!(error.contains("every id range"), "{error}");
}

#[test]
fn a_lease_directory_that_cannot_be_made_is_an_error() {
    let dir = LeaseDir::new("file");
    std::fs::write(&dir.0, "").unwrap();
    let error = IdLease::acquire_in(&dir.0.join("leases"))
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("Failed to create"), "{error}");
}

#[test]
fn a_lease_file_that_cannot_be_opened_is_an_error() {
    let dir = LeaseDir::new("unopenable");
    std::fs::create_dir_all(dir.0.join("1")).unwrap();
    let error = IdLease::acquire_in(&dir.0).err().unwrap().to_string();
    assert!(error.contains("Failed to open"), "{error}");
}

/// What a change of identity does in a process without the capabilities
/// for it (these tests do not run as host root, and changing ids there
/// would change the test runner's), encoded as its stage and errno.
fn outcome(result: Result<(), Fail>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(Fail(stage, errno)) => stage as i32 * 1000 + errno,
    }
}

fn failed(stage: Stage, errno: i32) -> i32 {
    outcome(Err(Fail(stage, errno)))
}

fn is_root() -> bool {
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

#[test]
fn without_capabilities_the_workload_user_cannot_be_reached_and_nothing_is_dropped_silently() {
    if is_root() {
        eprintln!("SKIP: as host root the switch would succeed");
        return;
    }
    let code = in_child(|| {
        outcome(become_workload_user(
            DEFAULT_WORKLOAD_ID,
            DEFAULT_WORKLOAD_ID,
        ))
    });
    assert_eq!(
        code % 256,
        failed(Stage::DropCapabilities, libc::EPERM) % 256
    );
}

#[test]
fn without_capabilities_namespace_root_cannot_be_reached() {
    if is_root() {
        eprintln!("SKIP: as host root the switch would succeed");
        return;
    }
    let code = in_child(|| outcome(become_namespace_root()));
    assert_eq!(code % 256, failed(Stage::SetGroups, libc::EPERM) % 256);
}

#[rstest]
#[case::user(libc::CLONE_NEWUSER, true)]
#[case::mount(libc::CLONE_NEWNS, true)]
#[case::pid(libc::CLONE_NEWPID, true)]
#[case::network(libc::CLONE_NEWNET, true)]
#[case::uts(libc::CLONE_NEWUTS, true)]
#[case::ipc(libc::CLONE_NEWIPC, true)]
#[case::cgroup_comes_later_inside_the_agents_cgroup(libc::CLONE_NEWCGROUP, false)]
fn the_first_child_creates_every_namespace_but_the_cgroup_one(
    #[case] flag: libc::c_int,
    #[case] created: bool,
) {
    assert_eq!(NAMESPACE_FLAGS & flag == flag, created);
}

/// With the namespace's capabilities, the bounding and ambient sets are
/// emptied; the switch then stops at setgroups, which an unprivileged
/// user namespace denies.
#[test]
fn in_a_user_namespace_capabilities_are_shed_before_the_groups_are_cleared() {
    crate::test_support::require_user_namespaces!();
    let code = crate::test_support::in_user_namespace(0, || {
        outcome(become_workload_user(
            DEFAULT_WORKLOAD_ID,
            DEFAULT_WORKLOAD_ID,
        ))
    });
    assert_eq!(code % 256, failed(Stage::SetGroups, libc::EPERM) % 256);
}
