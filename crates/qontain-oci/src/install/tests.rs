use super::*;

#[test]
fn failed_installs_leave_nothing_and_retry() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("rootfs");
    let err = install_dir(&target, |staging| {
        std::fs::write(staging.join("half"), b"x")?;
        anyhow::bail!("layer 2 is corrupt")
    });
    assert!(err.is_err());
    assert!(!target.exists());
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".staging-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");

    install_dir(&target, |staging| {
        Ok(std::fs::write(staging.join("full"), b"x")?)
    })
    .unwrap();
    assert!(target.join("full").exists());
    install_dir(&target, |_| panic!("already installed")).unwrap();
}

#[test]
fn concurrent_installs_fill_once() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("rootfs");
    let fills = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                install_dir(&target, |staging| {
                    fills.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    Ok(std::fs::write(staging.join("f"), b"x")?)
                })
                .unwrap()
            });
        }
    });
    assert_eq!(fills.into_inner(), 1);
}

#[rstest::rstest]
#[case::the_root("/", "install target has no parent")]
#[case::dotdot("a/..", "install target has no name")]
fn a_target_that_is_not_a_named_directory_is_an_error(#[case] target: &str, #[case] reason: &str) {
    let err = install_dir(Path::new(target), |_| panic!("filled")).unwrap_err();
    assert_eq!(err.to_string(), reason);
}

#[test]
fn a_file_in_the_way_of_the_target_fails_the_install_and_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("rootfs");
    std::fs::write(&target, b"in the way").unwrap();
    let err = install_dir(&target, |_| Ok(())).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("cannot install {}", target.display())
    );
    assert_eq!(std::fs::read(&target).unwrap(), b"in the way");
}
