//! `qontain compose`: a topology from a compose file, its detached
//! supervisor, status and replay.

mod common;

use common::{COMPOSE_FILE, SOLO_COMPOSE, Sandbox, fails, ok, run, wait_until};
use std::time::Duration;

/// How long a detached supervisor gets to start, notice it has no live
/// agents (the mock runtime starts none) and exit.
const SUPERVISOR_LIFETIME: Duration = Duration::from_secs(15);

/// The supervisor's pid from `compose up -d` output.
fn supervisor_pid(stdout: &str) -> i32 {
    stdout
        .split("(pid ")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("no supervisor pid in {stdout}"))
}

/// The supervisor's log path from `compose up -d` output.
fn supervisor_log(stdout: &str) -> String {
    stdout
        .split("log ")
        .nth(1)
        .and_then(|rest| rest.split(')').next())
        .unwrap_or_else(|| panic!("no supervisor log in {stdout}"))
        .to_string()
}

#[test]
fn a_missing_compose_file_is_an_error() {
    let s = Sandbox::new();
    let stderr = fails(s.cmd().args(["compose", "up", "--file", "missing.yaml"]));
    assert!(stderr.contains("missing.yaml"), "{stderr}");
}

#[test]
fn up_detached_starts_every_agent() {
    let s = Sandbox::new();
    s.write(
        COMPOSE_FILE,
        "agents:\n  worker:\n    image: worker:latest\n    ports: [\"8080:8080\"]\n",
    );
    let stdout = ok(s.mock().args(["compose", "up", "--detach"]));
    assert!(stdout.contains("Starting 1 agents"), "{stdout}");
    assert!(
        stdout.contains("All agents started in background"),
        "{stdout}"
    );
}

#[test]
fn an_invalid_compose_file_is_refused_with_its_path() {
    let s = Sandbox::new();
    s.write(
        COMPOSE_FILE,
        "agents:\n  worker:\n    image: worker:latest\n    budjet: {max_tokens: 1}\n",
    );
    let stderr = fails(s.mock().args(["compose", "up", "-d"]));
    assert!(stderr.contains(COMPOSE_FILE), "{stderr}");
    assert!(stderr.contains("budjet"), "{stderr}");
}

#[test]
fn up_fails_before_starting_anything_when_a_credential_secret_is_missing() {
    let s = Sandbox::new();
    s.write(
        COMPOSE_FILE,
        "agents:\n  a:\n    image: busybox:latest\n    outbound: [api.anthropic.com]\n    credentials:\n      api.anthropic.com: {header: x-api-key, from_env: QONTAIN_CLI_TEST_COMPOSE_KEY}\n",
    );
    let (out, stdout, stderr) = run(s.cmd().env_remove("QONTAIN_CLI_TEST_COMPOSE_KEY").args([
        "compose",
        "up",
        "-f",
        COMPOSE_FILE,
    ]));
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(
        stderr.contains("QONTAIN_CLI_TEST_COMPOSE_KEY is not set"),
        "{stderr}"
    );
    assert!(!stdout.contains("a started"), "{stdout}");
}

#[test]
fn down_without_a_supervisor_stops_the_agents() {
    let s = Sandbox::new();
    s.write("compose.yaml", SOLO_COMPOSE);
    for mut cmd in [s.cmd(), s.mock()] {
        let stdout = ok(cmd.args(["compose", "down", "--file", "compose.yaml"]));
        assert!(stdout.contains("All agents stopped"), "{stdout}");
    }
}

#[test]
fn status_lists_every_agent_as_a_table_and_as_json() {
    let s = Sandbox::new();
    s.write(
        "compose.yaml",
        "agents:\n  web:\n    image: web:latest\n    ports: [\"8080:8080\"]\n  api:\n    image: api:latest\n",
    );
    let stdout = ok(s
        .cmd()
        .args(["compose", "status", "--file", "compose.yaml"]));
    assert!(stdout.contains("AGENT"), "{stdout}");
    assert!(stdout.contains("STATUS"), "{stdout}");
    let stdout = ok(s
        .cmd()
        .args(["compose", "status", "--file", "compose.yaml", "--json"]));
    let rows: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        rows,
        serde_json::json!([
            {"agent": "api", "status": "stopped", "ports": [], "image": "api:latest"},
            {"agent": "web", "status": "stopped", "ports": ["8080:8080"], "image": "web:latest"},
        ])
    );
}

#[test]
fn replaying_a_run_without_an_event_log_is_an_error() {
    let s = Sandbox::new();
    s.write("compose.yaml", SOLO_COMPOSE);
    let stderr =
        fails(
            s.mock()
                .args(["compose", "replay", "run-missing", "--file", "compose.yaml"]),
        );
    assert!(stderr.contains("no event log"), "{stderr}");
}

#[test]
fn a_detached_replay_checks_the_run_before_spawning_a_supervisor() {
    let s = Sandbox::new();
    s.write("compose.yaml", SOLO_COMPOSE);
    for run_id in ["run-missing", "../../etc/passwd"] {
        let (out, stdout, _) =
            run(s
                .supervised()
                .args(["compose", "replay", run_id, "-d", "--file", "compose.yaml"]));
        assert_eq!(out.status.code(), Some(1), "{run_id}: {stdout}");
        assert!(!stdout.contains("Supervisor started"), "{run_id}: {stdout}");
    }
    assert_eq!(s.count_files("logs"), 0, "no supervisor log was opened");
}

#[test]
fn the_supervisor_exits_and_cleans_up_when_no_agent_is_alive() {
    let s = Sandbox::new();
    s.write("compose.yaml", SOLO_COMPOSE);
    let stdout = ok(s
        .mock()
        .args(["compose", "supervise", "--file", "compose.yaml"]));
    assert!(stdout.contains("Supervisor running"), "{stdout}");
    assert!(
        stdout.contains("All agents have exited; supervisor exiting"),
        "{stdout}"
    );
    assert_eq!(s.count_files("supervisors"), 0);
}

#[test]
fn up_detached_hands_off_to_a_supervisor_that_logs_and_cleans_up() {
    let s = Sandbox::new();
    s.write("compose.yaml", SOLO_COMPOSE);
    let stdout = ok(s
        .supervised()
        .args(["compose", "up", "--detach", "--file", "compose.yaml"]));
    assert!(
        stdout.contains("Supervisor started in background (pid"),
        "{stdout}"
    );
    assert!(
        stdout.contains("All agents started in background"),
        "{stdout}"
    );

    let log = supervisor_log(&stdout);
    wait_until("the supervisor log", SUPERVISOR_LIFETIME, || {
        std::fs::read_to_string(&log).is_ok_and(|text| text.contains("Supervisor running"))
    });
    wait_until(
        "the supervisor to remove its state",
        SUPERVISOR_LIFETIME,
        || s.count_files("supervisors") == 0,
    );
}

#[test]
fn up_detached_reports_a_supervisor_that_fails_to_start() {
    let s = Sandbox::new();
    // A local image whose embedded spec is not a spec: the supervisor
    // fails building the agent, after this process has handed off.
    let store = qontain_oci::AgentImageStore::new(&s.qontain_dir().join("agent-images")).unwrap();
    store.build("broken:1", b"{}", s.dir.path()).unwrap();
    s.write("compose.yaml", "agents:\n  solo:\n    image: broken:1\n");

    let (out, stdout, stderr) =
        run(s
            .supervised()
            .args(["compose", "up", "-d", "--file", "compose.yaml"]));
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(!stdout.contains("All agents started"), "{stdout}");
    assert!(
        stderr.contains("supervisor exited during startup"),
        "{stderr}"
    );
    assert!(
        stderr.contains("invalid agent spec"),
        "log tail relayed: {stderr}"
    );
}

#[test]
fn a_local_image_that_cannot_be_read_is_an_error_not_a_registry_image() {
    let s = Sandbox::new();
    let store = qontain_oci::AgentImageStore::new(&s.qontain_dir().join("agent-images")).unwrap();
    let digest = store.build("solo:latest", b"{}", s.dir.path()).unwrap();
    let manifest = s
        .qontain_dir()
        .join("agent-images/blobs/sha256")
        .join(digest.trim_start_matches("sha256:"));
    std::fs::remove_file(manifest).unwrap();
    s.write(COMPOSE_FILE, SOLO_COMPOSE);

    let (out, stdout, stderr) = run(s.mock().args(["compose", "up", "-d"]));
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(
        stderr.contains("agent 'solo': local image solo:latest"),
        "{stderr}"
    );
    assert!(!stdout.contains("All agents started"), "{stdout}");
}

#[test]
fn supervisor_logs_of_same_named_compose_files_do_not_collide() {
    let s = Sandbox::new();
    let mut logs = Vec::new();
    for _ in 0..2 {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(COMPOSE_FILE), SOLO_COMPOSE).unwrap();
        let stdout = ok(s
            .supervised()
            .args(["compose", "up", "-d"])
            .current_dir(dir.path()));
        logs.push(supervisor_log(&stdout));
    }
    assert_ne!(logs[0], logs[1]);
    assert!(
        logs[0].contains("supervisor-qontain-compose-"),
        "{}",
        logs[0]
    );
}

/// A supervisor that can no longer read qontain's state (its ~/.qontain is
/// gone) gives up and exits instead of supervising nothing forever.
#[test]
fn a_supervisor_whose_state_vanished_exits() {
    use std::os::unix::fs::PermissionsExt;
    let s = Sandbox::new();
    s.write(COMPOSE_FILE, SOLO_COMPOSE);
    let pid = supervisor_pid(&ok(s.supervised().args(["compose", "up", "-d"])));
    std::fs::remove_dir_all(s.home.path().join(".qontain")).unwrap();
    let home = s.home.path();
    std::fs::set_permissions(home, std::fs::Permissions::from_mode(0o500)).unwrap();

    // SAFETY: signal 0 only checks that `pid` exists; nothing is delivered.
    let alive = || unsafe { libc::kill(pid, 0) } == 0;
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while alive() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(250));
    }
    std::fs::set_permissions(home, std::fs::Permissions::from_mode(0o700)).unwrap();
    if alive() {
        // SAFETY: `pid` is the supervisor this test started.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        panic!("supervisor {pid} kept running without its state");
    }
}
