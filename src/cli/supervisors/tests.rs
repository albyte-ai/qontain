use super::*;

/// How long a test child gets to install its signal handler.
const START_TIMEOUT: Duration = Duration::from_secs(5);

/// A shell running `script`, returned once the script has touched
/// `$READY`; reaped as soon as it dies so a dead pid does not linger as a
/// zombie that still answers kill(pid, 0).
fn started(script: &str) -> u32 {
    let dir = tempfile::tempdir().unwrap();
    let ready = dir.path().join("ready");
    let mut child = std::process::Command::new("sh")
        .args(["-c", script])
        .env("READY", &ready)
        .spawn()
        .unwrap();
    let pid = child.id();
    std::thread::spawn(move || child.wait());
    let deadline = std::time::Instant::now() + START_TIMEOUT;
    while !ready.exists() {
        assert!(std::time::Instant::now() < deadline, "child never started");
        std::thread::sleep(Duration::from_millis(10));
    }
    pid
}

#[tokio::test]
async fn sigterm_then_sigkill_and_nothing_for_pids_that_are_gone() {
    let polite = started("touch \"$READY\"; exec sleep 30");
    let stubborn = started("trap '' TERM; touch \"$READY\"; while :; do sleep 0.1; done");
    let outcomes = stop_all(
        &[polite, stubborn, 0, 99_999_999],
        Duration::from_millis(600),
    )
    .await;
    assert_eq!(
        outcomes,
        [
            (polite, Stopped::Exited),
            (stubborn, Stopped::Killed),
            (0, Stopped::NotRunning),
            (99_999_999, Stopped::NotRunning),
        ]
    );
    assert!(!is_alive(stubborn));
}

#[test]
fn a_process_of_another_user_is_not_permitted_not_gone() {
    if nix::unistd::geteuid().is_root() {
        return;
    }
    assert_eq!(terminate(1), Stopped::NotPermitted);
    assert!(is_alive(1));
}
