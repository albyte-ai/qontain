use super::*;

/// A child that is reaped as soon as it dies, so a dead pid does not
/// linger as a zombie that still answers kill(pid, 0).
fn reaped(script: &str) -> u32 {
    let mut child = std::process::Command::new("sh")
        .args(["-c", script])
        .spawn()
        .unwrap();
    let pid = child.id();
    std::thread::spawn(move || child.wait());
    pid
}

#[tokio::test]
async fn sigterm_then_sigkill() {
    let polite = reaped("sleep 30");
    let stubborn = reaped("trap '' TERM; while :; do sleep 0.1; done");
    std::thread::sleep(Duration::from_millis(200));
    let outcomes = stop_all(&[polite, stubborn, 0], Duration::from_millis(600)).await;
    assert_eq!(
        outcomes,
        [
            (polite, Stopped::Exited),
            (stubborn, Stopped::Killed),
            (0, Stopped::NotRunning)
        ]
    );
    assert!(!is_alive(stubborn));
}
