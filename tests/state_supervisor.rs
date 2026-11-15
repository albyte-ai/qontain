mod common;

use common::state_fixture_json;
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

    let pid = dead_pid();
    supervisor::write(&SupervisorState {
        pid,
        broker_port: Some(40123),
        compose_file: compose.to_string_lossy().to_string(),
        started_at: 1_700_000_000,
        state_file: None,
    })
    .unwrap();

    let state = supervisor::read(compose).unwrap().unwrap();
    assert_eq!(state.pid, pid);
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
        pid: dead_pid(),
        broker_port: None,
        compose_file: a.to_string_lossy().to_string(),
        started_at: 0,
        state_file: None,
    })
    .unwrap();
    assert!(supervisor::read(a).unwrap().is_some());
    assert!(supervisor::read(b).unwrap().is_none());

    // --- a corrupt state file is an error, not "no supervisor" ---
    let c = Path::new("/proj/c/compose.yaml");
    let path = supervisor::state_path(c).unwrap();
    std::fs::write(&path, "definitely not json").unwrap();
    let err = supervisor::read(c).unwrap_err().to_string();
    assert!(err.contains("Corrupt supervisor state"), "{err}");
    // kill-all still reaches every readable supervisor.
    assert_eq!(supervisor::list_all().unwrap().len(), 1);
    std::fs::remove_file(&path).unwrap();

    // --- state file names are a stable hash of the canonical path ---
    assert_eq!(
        supervisor::state_path(a).unwrap().file_name().unwrap(),
        "5fe69c3e8e6f210f.json"
    );
    let project = home.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(project.join("compose.yaml"), "").unwrap();
    assert_eq!(
        supervisor::state_path(&project.join("./compose.yaml")).unwrap(),
        supervisor::state_path(&project.join("compose.yaml")).unwrap()
    );

    // --- state is private to the user ---
    {
        use std::os::unix::fs::PermissionsExt;
        let file = supervisor::state_path(a).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&file), 0o600);
        assert_eq!(mode(file.parent().unwrap()), 0o700);
        assert_eq!(mode(&home.path().join(".qontain")), 0o700);
    }

    // --- list_all + remove_stale (kept in this one sequential test because
    // HOME is process-global; a separate #[test] would race the shared
    // supervisors dir under parallel execution). ---
    // Clear whatever the earlier steps wrote so the count is deterministic.
    for s in supervisor::list_all().unwrap() {
        supervisor::remove_stale(&s).unwrap();
    }
    supervisor::write(&SupervisorState {
        pid: dead_pid(),
        broker_port: Some(9900),
        compose_file: "/list-a/compose.yaml".into(),
        started_at: 1,
        state_file: None,
    })
    .unwrap();
    supervisor::write(&SupervisorState {
        pid: dead_pid(),
        broker_port: None,
        compose_file: "/list-b/compose.yaml".into(),
        started_at: 2,
        state_file: None,
    })
    .unwrap();

    let mut all = supervisor::list_all().unwrap();
    assert_eq!(all.len(), 2);
    // list_all populates the on-disk path so removal is exact.
    assert!(all.iter().all(|s| s.state_file.is_some()));

    // remove_stale deletes the exact file it was loaded from.
    all.sort_by_key(|s| s.pid);
    supervisor::remove_stale(&all[0]).unwrap();
    assert_eq!(supervisor::list_all().unwrap().len(), 1);
}

/// The pid of a process that has exited and been reaped, so it names nothing
/// and nothing real can be signalled through it.
fn dead_pid() -> u32 {
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let pid = child.id();
    child.wait().unwrap();
    pid
}

#[test]
fn current_supervisor_state_loads() {
    let state: SupervisorState =
        serde_json::from_value(state_fixture_json("current/supervisor.json")).unwrap();
    assert_eq!(state.pid, 50211);
    assert_eq!(state.broker_port, Some(41877));
    assert!(state.state_file.is_none());
    let mut written = serde_json::to_value(&state).unwrap();
    written.as_object_mut().unwrap().remove("state_file");
    assert_eq!(written, state_fixture_json("current/supervisor.json"));
}

#[test]
fn removing_a_supervisor_record_that_is_already_gone_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("0123456789abcdef.json");
    std::fs::write(&path, "{}").unwrap();
    let state = SupervisorState {
        pid: 1,
        broker_port: None,
        compose_file: "/x/compose.yaml".into(),
        started_at: 0,
        state_file: Some(path.clone()),
    };
    supervisor::remove_stale(&state).unwrap();
    assert!(!path.exists());
    supervisor::remove_stale(&state).unwrap();
}
