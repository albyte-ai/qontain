use super::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

fn dir_with_mode(mode: u32) -> (tempfile::TempDir, std::fs::Metadata) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
    let meta = std::fs::metadata(dir.path()).unwrap();
    (dir, meta)
}

#[test]
fn the_owner_class_decides_access() {
    let (_dir, meta) = dir_with_mode(0o700);
    let (owner, group) = (meta.uid(), meta.gid());
    let other = owner.wrapping_add(12345);
    assert_eq!(volume_access(&meta, owner, None), VolumeAccess::Writable);
    assert_eq!(volume_access(&meta, other, None), VolumeAccess::Denied);

    let (_dir, meta) = dir_with_mode(0o770);
    assert_eq!(
        volume_access(&meta, other, Some(group)),
        VolumeAccess::Writable
    );
    assert_eq!(volume_access(&meta, other, None), VolumeAccess::Denied);

    let (_dir, meta) = dir_with_mode(0o777);
    assert_eq!(
        volume_access(&meta, other, None),
        VolumeAccess::WorldWritable
    );
    // The owner bits apply to the owner even when others may write.
    let (_dir, meta) = dir_with_mode(0o577);
    assert_eq!(volume_access(&meta, owner, None), VolumeAccess::Denied);
}

#[test]
fn an_unwritable_rw_volume_fails_naming_the_uid() {
    let (dir, meta) = dir_with_mode(0o755);
    let other = meta.uid().wrapping_add(12345);
    let host = dir.path().to_string_lossy().into_owned();
    let rw = VolumeMount::parse(&format!("{host}:/data:rw")).unwrap();
    let err = check_writable_volumes(std::slice::from_ref(&rw), other, None)
        .unwrap_err()
        .to_string();
    assert!(err.contains(&format!("host uid {other}")), "{err}");
    assert!(err.contains(&host), "{err}");

    let ro = VolumeMount::parse(&format!("{host}:/data:ro")).unwrap();
    check_writable_volumes(&[ro], other, None).unwrap();
    check_writable_volumes(&[rw], meta.uid(), None).unwrap();
}

#[test]
fn a_world_writable_volume_is_allowed_with_a_warning_and_a_missing_one_is_an_error() {
    let (dir, meta) = dir_with_mode(0o777);
    let other = meta.uid().wrapping_add(12345);
    let host = dir.path().to_string_lossy().into_owned();
    check_writable_volumes(
        &[VolumeMount::parse(&format!("{host}:/data")).unwrap()],
        other,
        None,
    )
    .unwrap();
    let missing = format!("{host}/missing");
    let err = check_writable_volumes(
        &[VolumeMount::parse(&format!("{missing}:/data")).unwrap()],
        other,
        None,
    )
    .unwrap_err();
    assert!(err.to_string().contains(&missing), "{err}");
    let file = dir.path().join("file");
    std::fs::write(&file, "").unwrap();
    let file_volume = VolumeMount::parse(&format!("{}:/data", file.display())).unwrap();
    check_writable_volumes(&[file_volume], other, None).unwrap();
}

#[test]
fn a_volume_without_an_acl_has_none() {
    let (dir, _) = dir_with_mode(0o700);
    assert!(!has_access_acl(&dir.path().to_string_lossy()));
    assert!(!has_access_acl("with\0nul"));
}

fn spec(isolation: &str, extra: &str) -> AgentSpec {
    AgentSpec::parse(&format!(
        "name: a\nversion: \"1\"\nruntime:\n  base: busybox\n  isolation: {isolation}\n  \
         resources: {{memory: 256m, cpus: 1.5}}\nmodel: none\nentrypoint: /run.sh\n{extra}"
    ))
    .unwrap()
}

fn config(broker_port: Option<u16>) -> StartConfig {
    let dir = tempfile::tempdir().unwrap();
    let usage = crate::state::usage::UsageStore::with_path(dir.path().join("u.json")).unwrap();
    StartConfig {
        name: "worker".into(),
        ports: vec![],
        env: vec![],
        network: None,
        broker: broker_port.map(|port| crate::runtime::BrokerHandle {
            broker: std::sync::Arc::new(
                crate::network::broker::EgressBroker::new_insecure_for_tests(usage),
            ),
            port,
            token: None,
        }),
        reset_usage: None,
    }
}

#[rstest::rstest]
#[case::a_container_keeps_fractional_cpus("container", Limits { memory_mb: 256, cpus: 1.5 })]
#[case::a_microvm_gets_whole_vcpus("microvm", Limits { memory_mb: 256, cpus: 2.0 })]
fn the_limits_follow_the_isolation(#[case] isolation: &str, #[case] expected: Limits) {
    assert_eq!(limits(&spec(isolation, "")).unwrap(), expected);
}

#[test]
fn the_sandbox_runs_the_spec_within_its_limits() {
    let volume = tempfile::tempdir().unwrap();
    let spec = spec(
        "container",
        &format!(
            "workdir: /app\npermissions:\n  network:\n    direct: [\"10.0.0.0/8\"]\nvolumes: [\"{}:/data:ro\"]\n",
            volume.path().display()
        ),
    );
    let volumes = vec![VolumeMount::parse(&spec.volumes[0]).unwrap()];
    let config = sandbox_config(
        &spec,
        &config(Some(9118)),
        "/images/busybox".into(),
        vec!["A=1".into()],
        &volumes,
        &[(8080, 80)],
        false,
    )
    .unwrap();
    assert_eq!(config.name, "worker");
    assert_eq!(config.root_path, "/images/busybox");
    assert_eq!(config.entrypoint, "/run.sh");
    assert_eq!(config.env, ["A=1"]);
    assert_eq!(config.workdir, "/app");
    assert_eq!(config.memory_bytes, 256 * 1024 * 1024);
    assert_eq!(config.cpu_millicores, 1500);
    assert_eq!(config.pids_max, AGENT_PIDS_MAX);
    assert_eq!(config.ports, [(8080, 80)]);
    assert_eq!(
        config.volumes,
        [(
            volume.path().display().to_string(),
            "/data".to_string(),
            true
        )]
    );
    assert_eq!(config.allowed_outbound, ["10.0.0.0/8"]);
    assert_eq!(config.broker_port, Some(9118));
    assert!(config.vmm.is_none());
}

#[test]
fn a_spec_without_a_workdir_starts_in_the_root_unbrokered() {
    let config = sandbox_config(
        &spec("container", ""),
        &config(None),
        "/r".into(),
        vec![],
        &[],
        &[],
        false,
    )
    .unwrap();
    assert_eq!(config.workdir, DEFAULT_WORKDIR);
    assert_eq!(config.broker_port, None);
}

#[cfg(not(krun_sandbox))]
#[test]
fn a_microvm_is_refused_by_a_build_without_microvm_support() {
    let err = sandbox_config(
        &spec("microvm", ""),
        &config(None),
        "/r".into(),
        vec![],
        &[],
        &[],
        true,
    )
    .unwrap_err();
    assert!(err.to_string().contains("no microVM support"), "{err}");
}

#[test]
fn a_spec_with_bad_limits_is_refused() {
    let mut spec = spec("container", "");
    spec.runtime.resources.memory = "0".into();
    assert!(limits(&spec).is_err());
    assert!(sandbox_config(&spec, &config(None), "/r".into(), vec![], &[], &[], false).is_err());
}

#[tokio::test]
async fn starting_without_root_is_refused_before_anything_is_pulled() {
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let paths = RuntimePaths::new(dir.path());
    let err = start(
        &spec("container", ""),
        &config(None),
        &[],
        &paths,
        false,
        AgentState::default(),
    )
    .await
    .err()
    .unwrap();
    assert!(err.to_string().contains("need root"), "{err}");
    assert!(!paths.images().exists(), "an image was pulled");
}
