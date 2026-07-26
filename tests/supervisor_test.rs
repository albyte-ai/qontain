use qontain::state::supervisor::{self, SupervisorState};
use std::path::Path;

/// One sequential test: HOME is process-global, so all supervisor-state
/// interactions live in a single test to avoid env races.
#[test]
fn supervisor_state_lifecycle() {
    let home = tempfile::tempdir().unwrap();
    unsafe {
        std::env::set_var("HOME", home.path());
    }

    // --- roundtrip and removal ---
    let compose = Path::new("/work/project/qontain-compose.yaml");
    assert!(supervisor::read(compose).unwrap().is_none());

    supervisor::write(&SupervisorState {
        pid: 12345,
        broker_port: Some(40123),
        compose_file: compose.to_string_lossy().to_string(),
        started_at: 1_700_000_000,
    })
    .unwrap();

    let state = supervisor::read(compose).unwrap().unwrap();
    assert_eq!(state.pid, 12345);
    assert_eq!(state.broker_port, Some(40123));
    assert_eq!(state.compose_file, "/work/project/qontain-compose.yaml");

    supervisor::remove(compose).unwrap();
    assert!(supervisor::read(compose).unwrap().is_none());
    // Removing twice is fine
    supervisor::remove(compose).unwrap();

    // --- different compose files get different state paths ---
    let a = Path::new("/proj/a/compose.yaml");
    let b = Path::new("/proj/b/compose.yaml");
    assert_ne!(
        supervisor::state_path(a).unwrap(),
        supervisor::state_path(b).unwrap()
    );

    supervisor::write(&SupervisorState {
        pid: 1,
        broker_port: None,
        compose_file: a.to_string_lossy().to_string(),
        started_at: 0,
    })
    .unwrap();
    assert!(supervisor::read(a).unwrap().is_some());
    assert!(supervisor::read(b).unwrap().is_none());

    // --- corrupt state file reads as None ---
    let c = Path::new("/proj/c/compose.yaml");
    let path = supervisor::state_path(c).unwrap();
    std::fs::write(&path, "definitely not json").unwrap();
    assert!(supervisor::read(c).unwrap().is_none());
}
