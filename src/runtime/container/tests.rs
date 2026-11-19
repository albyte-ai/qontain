use super::*;
use crate::runtime::sandbox_registry::{ChildProcess, Sandbox};
use rstest::rstest;

/// Well under `GRACE_SECS`: a stop that waited out the grace period took
/// too long.
const PROMPT: Duration = Duration::from_secs(10);
const GRACE_SECS: u64 = 30;

/// Whether `pid` ignores SIGTERM, from the `SigIgn` mask in its status.
fn ignores_sigterm(pid: u32) -> bool {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    status
        .lines()
        .find_map(|l| l.strip_prefix("SigIgn:"))
        .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        .is_some_and(|mask| mask & (1 << (libc::SIGTERM - 1)) != 0)
}

fn runtime() -> (ContainerRuntime, tempfile::TempDir) {
    crate::runtime::testing::trace_everything();
    let dir = tempfile::tempdir().unwrap();
    let runtime = ContainerRuntime::with_paths(RuntimePaths::new(dir.path())).unwrap();
    (runtime, dir)
}

fn record(id: &str, name: &str, pid: u32) -> AgentState {
    AgentState {
        id: id.into(),
        name: name.into(),
        image: "img".into(),
        pid,
        pid_start_time: ProcessIdentity::capture(pid).start_time,
        isolation: "native".into(),
        ..Default::default()
    }
}

fn sleeper() -> std::process::Child {
    std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap()
}

#[tokio::test]
async fn stop_releases_a_sandbox_whose_record_is_gone() {
    let (runtime, _dir) = runtime();
    let child = sleeper();
    let pid = child.id();
    runtime
        .sandboxes
        .insert("id-1", "orphan", Sandbox::new(ChildProcess::new(child)));
    runtime.stop_agent("orphan", false, 5).await.unwrap();
    assert!(
        runtime.sandboxes.get("id-1").is_none(),
        "sandbox still held"
    );
    #[cfg(target_os = "linux")]
    assert!(
        !std::path::Path::new(&format!("/proc/{pid}")).exists(),
        "agent still running or unreaped"
    );
    let _ = pid;
}

#[tokio::test]
async fn an_exited_sandbox_is_not_running_and_stops_at_once() {
    let (runtime, _dir) = runtime();
    let child = sleeper();
    let pid = child.id();
    runtime
        .state
        .register_agent(record("id-2", "quitter", pid))
        .unwrap();
    runtime
        .sandboxes
        .insert("id-2", "quitter", Sandbox::new(ChildProcess::new(child)));
    assert!(runtime.is_agent_running("quitter").await.unwrap());
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as i32), Signal::SIGKILL).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while runtime.is_agent_running("quitter").await.unwrap() {
        assert!(std::time::Instant::now() < deadline, "exit never noticed");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let started = std::time::Instant::now();
    runtime
        .stop_agent("quitter", false, GRACE_SECS)
        .await
        .unwrap();
    assert!(started.elapsed() < PROMPT, "{:?}", started.elapsed());
    assert!(runtime.state.get_agent("quitter").unwrap().is_none());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_zombie_is_not_counted_as_running() {
    let (runtime, _dir) = runtime();
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let agent = record("id-3", "zombie", child.id());
    runtime.state.register_agent(agent).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while super::super::process::proc_stat(child.id()).is_some_and(|s| s.state != 'Z') {
        assert!(std::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!runtime.is_agent_running("zombie").await.unwrap());
    assert!(runtime.list_agents(false).await.unwrap().is_empty());
    let all = runtime.list_agents(true).await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].status, "exited");
    let started = std::time::Instant::now();
    runtime
        .stop_agent("zombie", false, GRACE_SECS)
        .await
        .unwrap();
    assert!(started.elapsed() < PROMPT, "waited on a zombie");
    child.wait().unwrap();
}

#[tokio::test]
async fn listing_does_not_prune_state() {
    let (runtime, _dir) = runtime();
    runtime
        .state
        .register_agent(record("dead", "dead", u32::MAX - 1))
        .unwrap();
    assert!(runtime.list_agents(false).await.unwrap().is_empty());
    assert!(runtime.inspect("dead").await.is_ok());
    assert!(runtime.state.get_agent("dead").unwrap().is_some());
}

#[tokio::test]
async fn inspect_reports_the_recorded_budget() {
    let (runtime, _dir) = runtime();
    let mut agent = record("b", "budgeted", std::process::id());
    agent.budget = Some(crate::spec::Budget {
        max_tokens: Some(10),
        max_cost_usd: None,
        max_duration_secs: None,
        max_tool_calls: None,
        max_concurrent_requests: None,
        on_exceed: Default::default(),
        ..Default::default()
    });
    runtime.state.register_agent(agent).unwrap();
    let info = runtime.inspect("budgeted").await.unwrap();
    assert_eq!(info.status, "running");
    assert_eq!(info.budget.unwrap().max_tokens, Some(10));
}

#[tokio::test]
async fn pausing_a_recorded_process_stops_and_continues_it() {
    let (runtime, _dir) = runtime();
    let mut child = sleeper();
    runtime
        .state
        .register_agent(record("p", "pausey", child.id()))
        .unwrap();
    // Signals are delivered asynchronously: wait for the state change.
    let pid = child.id();
    let reaches = |stopped: bool| async move {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            let state = super::super::process::proc_stat(pid).map(|s| s.state);
            if cfg!(not(target_os = "linux")) || (state == Some('T')) == stopped {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    };
    runtime.pause_agent("pausey").await.unwrap();
    assert!(reaches(true).await, "not stopped");
    runtime.resume_agent("pausey").await.unwrap();
    assert!(reaches(false).await, "not continued");
    child.kill().unwrap();
    child.wait().unwrap();
}

#[tokio::test]
async fn docker_agents_cannot_be_paused_yet() {
    let (runtime, _dir) = runtime();
    let mut agent = record("d", "dockerish", 0);
    agent.isolation = "docker".into();
    runtime.state.register_agent(agent).unwrap();
    let err = runtime.pause_agent("dockerish").await.unwrap_err();
    assert!(err.to_string().contains("cannot be paused"), "{err}");
}

#[tokio::test]
async fn a_name_held_by_a_live_agent_is_refused() {
    let (runtime, _dir) = runtime();
    runtime
        .state
        .register_agent(record("held", "worker", std::process::id()))
        .unwrap();
    let name = AgentName::parse("worker").unwrap();
    let err = runtime.claim_name(&name, "i", None).await.unwrap_err();
    assert!(err.to_string().contains("already running"), "{err}");
    // The live agent's record is untouched.
    assert!(runtime.state.get_agent("held").unwrap().is_some());
}

#[tokio::test]
async fn a_refused_duplicate_start_leaves_the_live_agents_usage_alone() {
    let (runtime, dir) = runtime();
    runtime
        .state
        .register_agent(record("held", "worker", std::process::id()))
        .unwrap();
    let usage_file = dir.path().join("usage.json");
    let usage = crate::state::usage::UsageStore::with_path(usage_file.clone()).unwrap();
    usage.record("worker", 100, 50, 0.25, 0, 0).unwrap();
    usage.flush().unwrap();
    let spec = AgentSpec::parse(
        "name: worker\nversion: \"1\"\nruntime:\n  base: alpine\n  isolation: container\n\
         model: none\nentrypoint: a\n",
    )
    .unwrap();
    let config = StartConfig {
        name: "worker".into(),
        ports: vec![],
        env: vec![],
        network: None,
        broker: None,
        reset_usage: Some(usage_file.clone()),
    };
    let err = runtime.start_agent(&spec, &config).await.unwrap_err();
    assert!(err.to_string().contains("already running"), "{err}");
    let fresh = crate::state::usage::UsageStore::with_path(usage_file).unwrap();
    assert_eq!(fresh.get("worker").unwrap().total_tokens(), 150);
    assert_eq!(usage.get("worker").unwrap().cost_usd, 0.25);
}

#[tokio::test]
async fn a_dead_agents_name_can_be_reused() {
    let (runtime, _dir) = runtime();
    runtime
        .state
        .register_agent(record("gone", "worker", u32::MAX - 1))
        .unwrap();
    let name = AgentName::parse("worker").unwrap();
    let claim = runtime.claim_name(&name, "i", None).await.unwrap();
    assert!(runtime.state.get_agent("gone").unwrap().is_none());
    // A second start of the same name while the first is starting.
    let err = runtime.claim_name(&name, "j", None).await.unwrap_err();
    assert!(err.to_string().contains("already starting"), "{err}");
    drop(claim);
    assert!(runtime.claim_name(&name, "k", None).await.is_ok());
}

#[tokio::test]
async fn a_live_agents_attribution_address_is_not_reused() {
    let (runtime, _dir) = runtime();
    let mut agent = record("vm", "first", std::process::id());
    agent.container_ip = Some("0.77.1.1".into());
    runtime.state.register_agent(agent).unwrap();
    let name = AgentName::parse("second").unwrap();
    let err = runtime
        .claim_name(&name, "i", Some("0.77.1.1".into()))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("agent first already uses"),
        "{err}"
    );
    assert!(
        runtime
            .claim_name(&name, "i", Some("0.77.1.2".into()))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn the_first_start_reconciles_dead_agents_but_not_live_ones() {
    let (runtime, dir) = runtime();
    runtime
        .state
        .register_agent(record("dead", "dead", u32::MAX - 1))
        .unwrap();
    runtime
        .state
        .register_agent(record("live", "live", std::process::id()))
        .unwrap();
    let paths = RuntimePaths::new(dir.path());
    for name in ["dead", "live"] {
        std::fs::create_dir_all(paths.run_dir(name)).unwrap();
    }
    let _claim = runtime
        .claim_name(&AgentName::parse("new").unwrap(), "i", None)
        .await
        .unwrap();
    assert!(runtime.state.get_agent("dead").unwrap().is_none());
    assert!(runtime.state.get_agent("live").unwrap().is_some());
    assert!(!paths.run_dir("dead").exists());
    assert!(paths.run_dir("live").exists());
}

fn config(name: &str) -> StartConfig {
    StartConfig {
        name: name.into(),
        ports: vec![],
        env: vec![],
        network: None,
        broker: None,
        reset_usage: None,
    }
}

fn spec(isolation: &str) -> AgentSpec {
    AgentSpec::parse(&format!(
        "name: a\nversion: \"1\"\nruntime:\n  base: alpine\n  isolation: {isolation}\n\
         model: none\nentrypoint: a\n"
    ))
    .unwrap()
}

fn docker_record(id: &str, name: &str) -> AgentState {
    AgentState {
        isolation: backend::RECORDED_DOCKER.into(),
        ..record(id, name, 0)
    }
}

#[rstest]
#[case::path_escape("../escape")]
#[case::option_like("-rf")]
#[case::path("a/b")]
#[case::upper_case("UPPER")]
#[case::empty("")]
#[tokio::test]
async fn invalid_names_are_rejected_before_anything_starts(#[case] bad: &str) {
    let (runtime, dir) = runtime();
    let err = runtime
        .start_agent(&spec("container"), &config(bad))
        .await
        .unwrap_err();
    assert!(
        err.to_string().to_lowercase().contains("agent name"),
        "{bad}: {err}"
    );
    assert!(
        !dir.path().join("run").exists(),
        "a start got past validation"
    );
}

#[tokio::test]
async fn a_start_this_host_cannot_run_fails_and_leaves_no_claim_or_record() {
    let (runtime, dir) = runtime();
    let err = runtime
        .start_agent(&spec("container"), &config("worker"))
        .await
        .unwrap_err();
    let message = format!("{err:#}");
    assert!(
        message.contains("root") || message.contains("Docker"),
        "{message}"
    );
    assert!(runtime.state.get_agent("worker").unwrap().is_none());
    assert!(
        NameReservation::live_claim(&RuntimePaths::new(dir.path()).run_root(), "worker").is_none()
    );
}

#[cfg(not(krun_any))]
#[tokio::test]
async fn a_build_without_microvms_refuses_one_rather_than_downgrading() {
    let (runtime, _dir) = runtime();
    let err = runtime
        .start_agent(&spec("microvm"), &config("vm"))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains(backend::ALLOW_DOWNGRADE_ENV),
        "{err}"
    );
}

#[tokio::test]
async fn bad_port_mappings_are_refused_before_the_name_is_claimed() {
    let (runtime, dir) = runtime();
    let mut config = config("worker");
    config.ports = vec!["not-a-port".into()];
    assert!(
        runtime
            .start_agent(&spec("container"), &config)
            .await
            .is_err()
    );
    assert!(!RuntimePaths::new(dir.path()).run_root().exists());
}

#[tokio::test]
async fn a_docker_agent_is_not_stopped_or_forgotten_without_a_daemon() {
    let (runtime, _dir) = runtime();
    runtime
        .state
        .register_agent(docker_record("cid", "boxed"))
        .unwrap();
    let err = runtime.stop_agent("boxed", true, 0).await.unwrap_err();
    assert!(err.to_string().contains("was not stopped"), "{err}");
    assert!(
        runtime.state.get_agent("boxed").unwrap().is_some(),
        "the record of a container that may still run was dropped"
    );
    let err = runtime.container_logs("boxed", 5).await.unwrap_err();
    assert!(err.to_string().contains("docker is not available"), "{err}");
}

#[tokio::test]
async fn an_agent_on_no_record_is_not_found() {
    let (runtime, _dir) = runtime();
    let err = runtime.stop_agent("ghost", false, 1).await.unwrap_err();
    assert!(err.to_string().contains("not found"), "{err}");
    assert!(runtime.inspect("ghost").await.is_err());
    assert!(runtime.pause_agent("ghost").await.is_err());
}

#[tokio::test]
async fn inspect_reports_exited_and_unknown_agents() {
    let (runtime, _dir) = runtime();
    runtime
        .state
        .register_agent(record("dead", "dead", u32::MAX - 1))
        .unwrap();
    runtime
        .state
        .register_agent(docker_record("cid", "boxed"))
        .unwrap();
    assert_eq!(runtime.inspect("dead").await.unwrap().status, "stopped");
    assert_eq!(runtime.inspect("boxed").await.unwrap().status, "unknown");
    assert!(!runtime.is_agent_running("boxed").await.unwrap());
}

#[tokio::test]
async fn a_held_sandbox_is_stopped_gracefully_then_released() {
    let (runtime, _dir) = runtime();
    let mut agent = record("id-g", "graceful", 0);
    agent.cgroup_path = Some(format!("{}/graceful", cgroup::QONTAIN_CGROUP_ROOT));
    runtime.state.register_agent(agent).unwrap();
    runtime.sandboxes.insert(
        "id-g",
        "graceful",
        Sandbox::new(ChildProcess::new(sleeper())),
    );
    assert!(runtime.is_agent_running("graceful").await.unwrap());
    let started = std::time::Instant::now();
    runtime
        .stop_agent("graceful", false, GRACE_SECS)
        .await
        .unwrap();
    assert!(started.elapsed() < PROMPT, "sleep exits on SIGTERM");
    assert!(runtime.sandboxes.get("id-g").is_none());
    assert!(runtime.state.get_agent("id-g").unwrap().is_none());
}

#[tokio::test]
async fn a_held_sandbox_that_ignores_sigterm_is_killed_after_the_grace_period() {
    let (runtime, _dir) = runtime();
    let child = std::process::Command::new("sh")
        .args(["-c", "trap '' TERM; while :; do sleep 1; done"])
        .spawn()
        .unwrap();
    let pid = child.id();
    runtime
        .sandboxes
        .insert("id-s", "stubborn", Sandbox::new(ChildProcess::new(child)));
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !ignores_sigterm(pid) {
        assert!(
            std::time::Instant::now() < deadline,
            "the trap was never set"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    runtime.stop_agent("stubborn", false, 0).await.unwrap();
    assert!(runtime.sandboxes.get("id-s").is_none());
    #[cfg(target_os = "linux")]
    assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
}

#[tokio::test]
async fn a_held_sandbox_is_force_stopped_at_once() {
    let (runtime, _dir) = runtime();
    let child = sleeper();
    let pid = child.id();
    let mut agent = record("id-f", "forced", pid);
    // A cgroup that is gone: the kill falls back to the process itself.
    agent.cgroup_path = Some(format!(
        "{}/qontain-test-forced-{pid}",
        cgroup::QONTAIN_CGROUP_ROOT
    ));
    runtime.state.register_agent(agent).unwrap();
    runtime
        .sandboxes
        .insert("id-f", "forced", Sandbox::new(ChildProcess::new(child)));
    runtime.stop_agent("id-f", true, 30).await.unwrap();
    assert!(runtime.state.get_agent("id-f").unwrap().is_none());
    #[cfg(target_os = "linux")]
    assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
    let _ = pid;
}

#[tokio::test]
async fn a_held_sandbox_is_paused_and_resumed_by_signal() {
    let (runtime, _dir) = runtime();
    let child = sleeper();
    let pid = child.id();
    runtime
        .state
        .register_agent(record("id-p", "held", pid))
        .unwrap();
    runtime
        .sandboxes
        .insert("id-p", "held", Sandbox::new(ChildProcess::new(child)));
    runtime.pause_agent("held").await.unwrap();
    runtime.resume_agent("held").await.unwrap();
    runtime.stop_agent("held", true, 0).await.unwrap();
    runtime
        .state
        .register_agent(record("id-p", "held", pid))
        .unwrap();
    let err = runtime.pause_agent("held").await.unwrap_err();
    assert!(err.to_string().contains("is not running"), "{err}");
}

#[tokio::test]
async fn attach_returns_once_a_held_agent_exits() {
    let (runtime, _dir) = runtime();
    let child = std::process::Command::new("true").spawn().unwrap();
    runtime
        .sandboxes
        .insert("id-a", "brief", Sandbox::new(ChildProcess::new(child)));
    tokio::time::timeout(Duration::from_secs(5), runtime.attach("brief"))
        .await
        .expect("attach should return when the agent exits")
        .unwrap();
}

#[tokio::test]
async fn an_agent_that_died_after_the_first_start_frees_its_name_for_the_next() {
    let (runtime, _dir) = runtime();
    let name = AgentName::parse("worker").unwrap();
    drop(runtime.claim_name(&name, "first", None).await.unwrap());
    runtime
        .state
        .register_agent(record("gone", "worker", u32::MAX - 1))
        .unwrap();
    runtime
        .state
        .register_agent(record("other-gone", "other", u32::MAX - 1))
        .unwrap();
    let _claim = runtime.claim_name(&name, "second", None).await.unwrap();
    assert!(runtime.state.get_agent("gone").unwrap().is_none());
    assert!(
        runtime.state.get_agent("other-gone").unwrap().is_some(),
        "only the record of the name being claimed is dropped"
    );
}

#[tokio::test]
async fn attribution_is_checked_against_live_agents_and_live_claims() {
    let (runtime, dir) = runtime();
    runtime
        .state
        .register_agent(record("no-ip", "plain", std::process::id()))
        .unwrap();
    let me = ProcessIdentity::capture(std::process::id());
    let claim = |attribution: Option<&str>| Claim {
        pid: me.pid,
        start_time: me.start_time,
        instance_id: "i".into(),
        attribution: attribution.map(String::from),
    };
    let run_root = RuntimePaths::new(dir.path()).run_root();
    let _vm = NameReservation::create(
        &run_root,
        &AgentName::parse("starting-vm").unwrap(),
        &claim(Some("0.77.5.5")),
    )
    .unwrap();
    let _native = NameReservation::create(
        &run_root,
        &AgentName::parse("starting-native").unwrap(),
        &claim(None),
    )
    .unwrap();
    let name = AgentName::parse("new").unwrap();
    let err = runtime
        .claim_name(&name, "j", Some("0.77.5.5".into()))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("agent starting-vm already uses"),
        "{err}"
    );
    let _ok = runtime
        .claim_name(&name, "j", Some("0.77.6.6".into()))
        .await
        .unwrap();
}

#[tokio::test]
async fn held_sandboxes_are_listed_by_whether_they_have_exited() {
    let (runtime, _dir) = runtime();
    for (id, name) in [("id-up", "up"), ("id-down", "down")] {
        runtime
            .state
            .register_agent(record(id, name, std::process::id()))
            .unwrap();
    }
    runtime
        .sandboxes
        .insert("id-up", "up", Sandbox::new(ChildProcess::new(sleeper())));
    let quick = std::process::Command::new("true").spawn().unwrap();
    let entry = runtime
        .sandboxes
        .insert("id-down", "down", Sandbox::new(ChildProcess::new(quick)));
    entry.wait_exit(Duration::from_secs(5)).await;
    let all = runtime.list_agents(true).await.unwrap();
    let status = |name: &str| {
        all.iter()
            .find(|a| a.name == name)
            .map(|a| a.status.clone())
    };
    assert_eq!(status("up").as_deref(), Some("running"));
    assert_eq!(status("down").as_deref(), Some("exited"));
    runtime.stop_agent("up", true, 0).await.unwrap();
    runtime.stop_agent("down", true, 0).await.unwrap();
}

#[tokio::test]
async fn a_recorded_cgroup_that_is_gone_falls_back_to_signals() {
    let (runtime, _dir) = runtime();
    let mut child = sleeper();
    let mut agent = record("id-c", "grouped", child.id());
    agent.cgroup_path = Some(format!(
        "{}/qontain-test-gone-{}",
        cgroup::QONTAIN_CGROUP_ROOT,
        child.id()
    ));
    runtime.state.register_agent(agent).unwrap();
    let err = runtime.pause_agent("grouped").await.unwrap_err();
    assert!(err.to_string().contains("cgroup.freeze"), "{err}");
    runtime.stop_agent("grouped", true, 0).await.unwrap();
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
}

#[tokio::test]
async fn a_claimed_name_starts_its_budget_from_zero_even_if_the_start_then_fails() {
    let (runtime, dir) = runtime();
    let usage_file = dir.path().join("usage.json");
    let usage = crate::state::usage::UsageStore::with_path(usage_file.clone()).unwrap();
    usage.record("worker", 100, 0, 0.5, 0, 0).unwrap();
    usage.flush().unwrap();
    let mut config = config("worker");
    config.reset_usage = Some(usage_file.clone());
    assert!(
        runtime
            .start_agent(&spec("container"), &config)
            .await
            .is_err()
    );
    let fresh = crate::state::usage::UsageStore::with_path(usage_file).unwrap();
    assert_eq!(fresh.get("worker").unwrap().total_tokens(), 0);
}
