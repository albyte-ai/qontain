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

#[rstest::rstest]
#[case::an_error_with_a_backtrace("Stack backtrace:")]
#[case::a_panic_with_a_backtrace("stack backtrace:")]
fn the_error_before_a_backtrace_is_relayed_not_its_frames(#[case] header: &str) {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("x.log");
    let frames: String = (0..LOG_TAIL_LINES * 2)
        .map(|i| format!("  {i}: frame\n"))
        .collect();
    std::fs::write(
        &log,
        format!("starting\nError: invalid agent spec\n\n{header}\n{frames}"),
    )
    .unwrap();
    let tail = log_tail(&log);
    assert!(tail.ends_with("Error: invalid agent spec\n"), "{tail}");
    assert!(tail.starts_with("starting"), "{tail}");
}

#[test]
fn a_log_without_a_backtrace_is_relayed_up_to_its_last_lines() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("x.log");
    let lines: String = (0..LOG_TAIL_LINES * 2)
        .map(|i| format!("line {i}\n"))
        .collect();
    std::fs::write(&log, lines).unwrap();
    let tail = log_tail(&log);
    assert_eq!(tail.lines().count(), LOG_TAIL_LINES);
    assert_eq!(
        tail.lines().last(),
        Some(format!("line {}", LOG_TAIL_LINES * 2 - 1).as_str())
    );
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
