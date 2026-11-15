use super::*;

#[tokio::test]
async fn a_process_that_exits_during_startup_reports_its_log() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("x.log");
    std::fs::write(&log, "starting\nboom: bad image\n").unwrap();
    let mut child = Command::new("sh").args(["-c", "exit 3"]).spawn().unwrap();
    let err = wait_until_ready(&mut child, &log, Duration::from_secs(10), "agent", || {
        Ok(None::<()>)
    })
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("agent exited during startup"), "{err}");
    assert!(err.contains("boom: bad image"), "{err}");
}

#[tokio::test]
async fn readiness_wins_and_timeouts_fail() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("x.log");
    let mut child = Command::new("sleep").arg("5").spawn().unwrap();
    let mut polls = 0;
    let ready = wait_until_ready(&mut child, &log, Duration::from_secs(10), "x", || {
        polls += 1;
        Ok((polls > 2).then_some(polls))
    })
    .await
    .unwrap();
    assert_eq!(ready, 3);
    let err = wait_until_ready(&mut child, &log, Duration::from_millis(1), "x", || {
        Ok(None::<()>)
    })
    .await
    .unwrap_err();
    assert!(err.to_string().contains("did not start"), "{err}");
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn stable_hash_is_fixed() {
    assert_eq!(stable_hash(b""), 0xcbf2_9ce4_8422_2325);
    assert_eq!(stable_hash(b"a"), 0xaf63_dc4c_8601_ec8c);
    assert_ne!(
        stable_hash(b"/a/qontain-compose.yaml"),
        stable_hash(b"/b/qontain-compose.yaml")
    );
}
