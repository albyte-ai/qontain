use super::*;
use crate::test_support::{Scratch, is_root};
use rstest::rstest;
use std::time::{Duration, Instant};

fn config(scratch: &Scratch) -> NativeContainerConfig {
    NativeContainerConfig {
        name: "agent".into(),
        root_path: scratch.0.display().to_string(),
        entrypoint: "/bin/sh".into(),
        args: vec!["-c".into(), "true".into()],
        env: vec!["PATH=/bin".into()],
        workdir: "/".into(),
        memory_bytes: 1 << 20,
        cpu_millicores: 500,
        pids_max: 8,
        ports: vec![],
        volumes: vec![],
        allowed_outbound: vec![],
        broker_port: None,
        vmm: None,
    }
}

fn vmm(program: &str) -> Option<VmmLaunch> {
    Some(VmmLaunch {
        program: program.into(),
        args: vec!["-c".into(), "true".into()],
        env: vec![],
    })
}

fn without_network() -> SandboxOptions {
    SandboxOptions {
        network: SandboxNetwork::None,
        ..SandboxOptions::default()
    }
}

#[test]
fn a_live_sandbox_name_cannot_be_taken_twice() {
    let dir = Scratch::new("sandbox-names");
    let held = NameLock::acquire_in(&dir.0, "agent").unwrap();
    let error = NameLock::acquire_in(&dir.0, "agent")
        .err()
        .unwrap()
        .to_string();
    assert_eq!(error, "a sandbox named agent is already running");
    NameLock::acquire_in(&dir.0, "other").unwrap();
    drop(held);
    // A process another test forks shares the lock until it execs.
    let deadline = Instant::now() + Duration::from_secs(5);
    while NameLock::acquire_in(&dir.0, "agent").is_err() {
        assert!(
            Instant::now() < deadline,
            "a released name is never free again"
        );
        std::thread::yield_now();
    }
}

#[test]
fn a_name_lock_that_cannot_be_made_is_an_error() {
    let dir = Scratch::new("sandbox-nolock");
    std::fs::write(dir.path("file"), "").unwrap();
    let error = NameLock::acquire_in(&dir.path("file"), "agent")
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("Failed to create"), "{error}");
    std::fs::create_dir(dir.path("names")).unwrap();
    std::fs::create_dir(dir.path("names/agent")).unwrap();
    let error = NameLock::acquire_in(&dir.path("names"), "agent")
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("Failed to open"), "{error}");
}

#[test]
fn a_valid_start_yields_its_volumes_as_bind_mounts() {
    let scratch = Scratch::new("sandbox-valid");
    let mut config = config(&scratch);
    config.volumes = vec![("/srv/data".into(), "/data".into(), true)];
    let volumes = validate(&config, &SandboxOptions::default()).unwrap();
    assert_eq!(volumes.len(), 1);
    assert_eq!(
        (
            volumes[0].host_path.as_str(),
            volumes[0].container_path.as_str(),
            volumes[0].read_only
        ),
        ("/srv/data", "/data", true)
    );
}

#[rstest]
#[case::a_bad_name(|c: &mut NativeContainerConfig, _: &mut SandboxOptions| c.name = "../x".into(), "invalid sandbox name")]
#[case::a_volume_escaping_the_root(
    |c: &mut NativeContainerConfig, _: &mut SandboxOptions| c.volumes = vec![("/srv".into(), "/a/../etc".into(), false)],
    "'..'"
)]
#[case::a_relative_volume_target(
    |c: &mut NativeContainerConfig, _: &mut SandboxOptions| c.volumes = vec![("/srv".into(), "data".into(), true)],
    "absolute"
)]
#[case::a_hostname_as_a_direct_destination(
    |c: &mut NativeContainerConfig, _: &mut SandboxOptions| c.allowed_outbound = vec!["example.com".into()],
    "hostnames belong"
)]
#[case::a_uid_outside_the_map(
    |_: &mut NativeContainerConfig, o: &mut SandboxOptions| o.uid = namespace::ID_MAP_SIZE,
    "below 65536"
)]
#[case::a_gid_outside_the_map(
    |_: &mut NativeContainerConfig, o: &mut SandboxOptions| o.gid = namespace::ID_MAP_SIZE,
    "below 65536"
)]
#[case::ports_without_a_network(
    |c: &mut NativeContainerConfig, o: &mut SandboxOptions| { c.ports = vec![(8080, 80)]; *o = without_network(); },
    "without a network"
)]
#[case::direct_destinations_without_a_network(
    |c: &mut NativeContainerConfig, o: &mut SandboxOptions| { c.allowed_outbound = vec!["1.2.3.4".into()]; *o = without_network(); },
    "without a network"
)]
#[case::a_broker_without_a_network(
    |c: &mut NativeContainerConfig, o: &mut SandboxOptions| { c.broker_port = Some(1); *o = without_network(); },
    "without a network"
)]
fn a_start_that_cannot_be_confined_as_asked_is_refused_before_the_host_changes(
    #[case] change: fn(&mut NativeContainerConfig, &mut SandboxOptions),
    #[case] why: &str,
) {
    let scratch = Scratch::new("sandbox-refused");
    let (mut config, mut options) = (config(&scratch), SandboxOptions::default());
    change(&mut config, &mut options);
    let error = validate(&config, &options).unwrap_err().to_string();
    assert!(error.contains(why), "{error}");
    // Through the public API too, before any lock or cgroup.
    let error = NativeContainer::start_with(&config, &options)
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains(why), "{error}");
}

#[test]
fn a_nul_in_the_environment_is_refused_before_the_host_changes() {
    let scratch = Scratch::new("sandbox-nul");
    let config = NativeContainerConfig {
        env: vec!["A=\0".into()],
        ..config(&scratch)
    };
    let error = NativeContainer::start_with(&config, &SandboxOptions::default())
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("NUL"), "{error}");
}

#[test]
fn the_highest_ids_of_the_map_are_allowed() {
    let scratch = Scratch::new("sandbox-ids");
    let options = SandboxOptions {
        uid: namespace::ID_MAP_SIZE - 1,
        gid: namespace::ID_MAP_SIZE - 1,
        ..SandboxOptions::default()
    };
    validate(&config(&scratch), &options).unwrap();
}

#[test]
fn without_root_a_start_stops_at_the_name_lock_before_any_host_state() {
    if is_root() {
        eprintln!("SKIP: root takes the lock");
        return;
    }
    let scratch = Scratch::new("sandbox-unprivileged");
    let error = NativeContainer::start(&config(&scratch))
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains(NAME_LOCK_DIR), "{error}");
}

#[rstest]
#[case::an_agent(None, &["/images/x/rootfs"])]
#[case::a_vmm_by_absolute_path(vmm("/opt/bin/vmm"), &["/images/x/rootfs", "/opt/bin/vmm"])]
#[case::a_vmm_found_on_the_path(vmm("vmm"), &["/images/x/rootfs"])]
fn the_root_and_an_absolute_vmm_must_stay_reachable(
    #[case] launch: Option<VmmLaunch>,
    #[case] paths: &[&str],
) {
    let scratch = Scratch::new("sandbox-shadowed");
    let config = NativeContainerConfig {
        vmm: launch,
        ..config(&scratch)
    };
    let shadowed = shadowed_paths(None, Path::new("/images/x/rootfs"), &config);
    let expected: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
    assert_eq!(shadowed, expected);
}

#[test]
fn in_a_minimal_view_only_the_staging_directory_must_stay_reachable() {
    let scratch = Scratch::new("sandbox-shadowed-view");
    let config = NativeContainerConfig {
        vmm: vmm("/opt/bin/vmm"),
        ..config(&scratch)
    };
    let staging = Path::new("/run/qontain/views/agent");
    assert_eq!(
        shadowed_paths(Some(staging), Path::new("/images/x/rootfs"), &config),
        [staging.to_path_buf()]
    );
}

#[test]
fn a_vmm_in_the_host_tree_may_write_its_root_its_writable_volumes_devices_and_extras() {
    let scratch = Scratch::new("sandbox-writable");
    let config = config(&scratch);
    let volumes = [
        BindMount {
            host_path: "/srv/ro".into(),
            container_path: "/ro".into(),
            read_only: true,
        },
        BindMount {
            host_path: "/srv/rw".into(),
            container_path: "/rw".into(),
            read_only: false,
        },
    ];
    let options = SandboxOptions {
        vmm_writable: vec!["/run/sockets".into()],
        ..SandboxOptions::default()
    };
    let expected: Vec<PathBuf> = [
        config.root_path.as_str(),
        "/srv/rw",
        "/dev/kvm",
        "/dev/null",
        "/run/sockets",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();
    assert_eq!(vmm_writable_paths(&config, &options, &volumes), expected);
}

#[rstest]
#[case::an_agent_in_a_view(None, vec![], "only for a VMM")]
#[case::extra_writable_paths(vmm("/bin/sh"), vec![PathBuf::from("/x")], "read-write binds")]
#[case::a_relative_program(vmm("sh"), vec![], "absolute path")]
fn a_minimal_view_refuses_what_it_cannot_confine(
    #[case] launch: Option<VmmLaunch>,
    #[case] writable: Vec<PathBuf>,
    #[case] why: &str,
) {
    let scratch = Scratch::new("sandbox-view");
    let config = NativeContainerConfig {
        vmm: launch,
        ..config(&scratch)
    };
    let options = SandboxOptions {
        vmm_view: VmmView::Minimal {
            root_at: "/vm/root".into(),
            binds: vec![],
        },
        vmm_writable: writable,
        ..without_network()
    };
    let error = view_plan(&config, &options).err().unwrap().to_string();
    assert!(error.contains(why), "{error}");
}

#[test]
fn a_minimal_view_is_planned_for_a_vmm_and_none_for_the_host_tree() {
    let scratch = Scratch::new("sandbox-view-ok");
    let config = NativeContainerConfig {
        vmm: vmm("/bin/sh"),
        ..config(&scratch)
    };
    assert!(
        view_plan(&config, &SandboxOptions::default())
            .unwrap()
            .is_none()
    );
    let options = SandboxOptions {
        vmm_view: VmmView::Minimal {
            root_at: "/vm/root".into(),
            binds: vec![],
        },
        ..without_network()
    };
    let view = view_plan(&config, &options).unwrap().unwrap();
    assert!(view.writable().contains(&(PathBuf::from("/vm/root"), true)));
}

#[test]
fn an_agent_runs_its_entrypoint_under_seccomp_in_its_workdir() {
    let scratch = Scratch::new("sandbox-agent");
    let config = config(&scratch);
    let payload = Payload::new(&config, &SandboxOptions::default(), &[], None).unwrap();
    let Payload::Agent { workdir, .. } = payload else {
        panic!("an agent became a VMM");
    };
    assert_eq!(workdir.as_bytes(), b"/");
    let bad = NativeContainerConfig {
        workdir: "/a\0b".into(),
        ..config.clone()
    };
    let error = Payload::new(&bad, &SandboxOptions::default(), &[], None)
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("workdir contains a NUL byte"), "{error}");
}

#[test]
fn a_vmm_runs_its_program_confined_where_landlock_allows() {
    let scratch = Scratch::new("sandbox-vmm");
    let config = NativeContainerConfig {
        vmm: vmm("/bin/sh"),
        ..config(&scratch)
    };
    let usable = landlock::abi_version().is_some_and(|abi| abi >= 2);
    let Payload::Vmm { landlock, .. } =
        Payload::new(&config, &SandboxOptions::default(), &[], None).unwrap()
    else {
        panic!("a VMM became an agent");
    };
    assert_eq!(landlock.is_some(), usable);
    let options = SandboxOptions {
        vmm_view: VmmView::Minimal {
            root_at: "/vm/root".into(),
            binds: vec![],
        },
        ..without_network()
    };
    let view = view_plan(&config, &options).unwrap();
    let Payload::Vmm { landlock, .. } =
        Payload::new(&config, &options, &[], view.as_ref()).unwrap()
    else {
        panic!("a VMM became an agent");
    };
    assert_eq!(landlock.is_some(), usable);
}

#[test]
fn io_limits_name_each_backing_disk_once() {
    let scratch = Scratch::new("sandbox-io");
    let config = config(&scratch);
    let volumes = [BindMount {
        host_path: scratch.0.display().to_string(),
        container_path: "/data".into(),
        read_only: false,
    }];
    let limits = cgroup_limits(&config, &scratch.0, None, &volumes);
    assert!(limits.io_devices.len() <= 1, "{:?}", limits.io_devices);
    assert_eq!(limits.cpu_quota_us, 50_000);
    assert_eq!(limits.memory_bytes, 1 << 20);
    assert_eq!(limits.pids_max, 8);
    assert_eq!(limits.io_max_read_bps, Some(cgroup::DEFAULT_IO_READ_BPS));
    assert_eq!(limits.io_max_write_bps, Some(cgroup::DEFAULT_IO_WRITE_BPS));
}

#[test]
fn a_child_that_dies_before_it_is_ready_reports_why() {
    let pipe = Pipe::new().unwrap();
    let reporter = Reporter::new(&pipe.write);
    reporter.warn(Fail(Stage::MountOverlay, libc::ENODEV));
    drop(pipe.write);
    assert_eq!(
        reported_failure(&pipe.read).to_string(),
        "the sandbox exited during setup"
    );
    let pipe = Pipe::new().unwrap();
    let reporter = Reporter::new(&pipe.write);
    // SAFETY: the child reports and exits.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        reporter.fail(Fail(Stage::PivotRoot, libc::EINVAL));
    }
    drop(pipe.write);
    let error = reported_failure(&pipe.read).to_string();
    crate::test_support::wait(pid);
    assert!(error.contains("pivoting into the sandbox root"), "{error}");
}
