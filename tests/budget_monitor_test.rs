use qontain::runtime::budget_monitor::{BudgetMonitor, MonitoredAgent};
use qontain::spec::{Budget, BudgetAction};
use qontain::state::{AgentState, StateStore};
use std::time::Duration;

fn test_store() -> (StateStore, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = StateStore::with_path(dir.path().join("state.json")).unwrap();
    (store, dir)
}

fn spawn_sleeper() -> std::process::Child {
    std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("failed to spawn sleep")
}

fn register(store: &StateStore, id: &str, pid: u32) {
    store
        .register_agent(AgentState {
            id: id.into(),
            name: format!("{id}-agent"),
            image: "img".into(),
            pid,
            ports: vec![],
            started_at: "0".into(),
            isolation: "native".into(),
            cgroup_path: None,
            container_ip: None,
            ..Default::default()
        })
        .unwrap();
}

fn agent(id: &str, name: &str, budget: Budget, started_at: u64) -> MonitoredAgent {
    MonitoredAgent {
        id: id.into(),
        name: name.into(),
        budget,
        started_at,
    }
}

fn duration_budget(action: BudgetAction) -> Budget {
    Budget {
        max_tokens: None,
        max_cost_usd: None,
        max_duration_secs: Some(1),
        max_tool_calls: None,
        max_concurrent_requests: None,
        on_exceed: action,
        ..Default::default()
    }
}

fn past_start() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 100
}

#[tokio::test]
async fn monitor_kills_agent_on_duration_exceeded() {
    let (store, _dir) = test_store();
    let mut child = spawn_sleeper();
    let pid = child.id();
    register(&store, "over-budget", pid);

    let monitor = BudgetMonitor::with_interval(store, Duration::from_millis(100)).unwrap();
    // Budget already exceeded (started 100s ago, limit 1s) -> kill on first tick.
    // Agent is removed from state, so the monitor sees no alive agents and returns.
    monitor
        .run(vec![agent(
            "over-budget",
            "over-budget-agent",
            duration_budget(BudgetAction::Stop),
            past_start(),
        )])
        .await;

    // Reap and verify the child was killed by SIGKILL
    let status = child.wait().unwrap();
    assert!(!status.success());

    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(libc::SIGKILL));
    }
}

#[tokio::test]
async fn monitor_pauses_agent_when_action_is_pause() {
    let (store, _dir) = test_store();
    let mut child = spawn_sleeper();
    let pid = child.id();
    register(&store, "pausey", pid);

    let monitor = BudgetMonitor::with_interval(store, Duration::from_millis(100)).unwrap();
    // The monitor must EXIT on its own once the only agent is paused
    // (paused agents don't count as "still working"). Before the fix it
    // spun forever re-SIGSTOPing an already-stopped process, so a bounded
    // timeout here proves the spin-forever bug is gone.
    let run = tokio::time::timeout(
        Duration::from_secs(5),
        monitor.run(vec![agent(
            "pausey",
            "pausey-agent",
            duration_budget(BudgetAction::Pause),
            past_start(),
        )]),
    )
    .await;
    assert!(run.is_ok(), "monitor spun forever on a paused agent");

    // The process was actually stopped (state 'T'), not killed.
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let state_field = stat.rsplit(')').next().unwrap().trim().chars().next();
    assert_eq!(
        state_field,
        Some('T'),
        "expected stopped state, stat: {stat}"
    );

    // Clean up: SIGKILL works on stopped processes
    let _ = nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(pid as i32),
        nix::sys::signal::Signal::SIGKILL,
    );
    let _ = child.wait();
}

#[tokio::test]
async fn monitor_skips_pid_zero_agents_without_signaling() {
    // Docker-managed agents have pid 0. kill(0, sig) would signal the
    // monitor's own process group — the monitor must never do that. With a
    // pid-0 agent as the only entry, a pid-0 agent is never alive so it's skipped
    // and the monitor exits promptly, never calling kill.
    let (store, _dir) = test_store();
    register(&store, "dockerish", 0);

    let monitor = BudgetMonitor::with_interval(store, Duration::from_millis(50)).unwrap();
    let run = tokio::time::timeout(
        Duration::from_secs(3),
        monitor.run(vec![agent(
            "dockerish",
            "dockerish-agent",
            duration_budget(BudgetAction::Stop),
            past_start(),
        )]),
    )
    .await;
    // If kill(0, SIGKILL) had fired, this test process would be dead; the
    // fact that we return cleanly is itself the assertion.
    assert!(run.is_ok(), "monitor did not exit for a pid-0 agent");
}

#[tokio::test]
async fn monitor_exits_when_no_agents_alive() {
    let (store, _dir) = test_store();
    register(&store, "ghost", 99999999); // dead pid

    let monitor = BudgetMonitor::with_interval(store, Duration::from_millis(50)).unwrap();
    // Must return promptly instead of looping forever
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        monitor.run(vec![agent(
            "ghost",
            "ghost-agent",
            duration_budget(BudgetAction::Stop),
            past_start(),
        )]),
    )
    .await;
    assert!(result.is_ok(), "monitor did not exit after agents died");
}

#[tokio::test]
async fn monitor_leaves_agent_alone_when_under_budget() {
    let (store, _dir) = test_store();
    let mut child = spawn_sleeper();
    let pid = child.id();
    register(&store, "healthy", pid);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let generous = Budget {
        max_tokens: None,
        max_cost_usd: None,
        max_duration_secs: Some(3600),
        max_tool_calls: None,
        max_concurrent_requests: None,
        on_exceed: BudgetAction::Stop,
        ..Default::default()
    };

    let monitor = BudgetMonitor::with_interval(store, Duration::from_millis(50)).unwrap();
    let handle = tokio::spawn(async move {
        monitor
            .run(vec![agent("healthy", "healthy-agent", generous, now)])
            .await;
    });

    tokio::time::sleep(Duration::from_millis(400)).await;

    // Still alive
    assert!(std::path::Path::new(&format!("/proc/{pid}")).exists());

    handle.abort();
    let _ = child.kill();
    let _ = child.wait();
}

#[tokio::test]
async fn monitor_enforces_token_budget_from_usage_store() {
    // Token budgets are enforced from recorded usage, keyed by agent name.
    use qontain::state::usage::UsageStore;
    let (store, _d1) = test_store();
    let usage_dir = tempfile::tempdir().unwrap();
    let usage = UsageStore::with_path(usage_dir.path().join("usage.json")).unwrap();

    let mut child = spawn_sleeper();
    let pid = child.id();
    // id "tok1", name "tok1-agent" (matches register()'s naming)
    register(&store, "tok1", pid);
    // Record usage OVER the token budget, under the agent NAME.
    usage.record("tok1-agent", 3000, 0, 0.0, 0, 0).unwrap();

    let budget = Budget {
        max_tokens: Some(1000),
        max_cost_usd: None,
        max_duration_secs: None, // ONLY token budget -> proves non-duration path
        max_tool_calls: None,
        max_concurrent_requests: None,
        on_exceed: BudgetAction::Stop,
        ..Default::default()
    };

    let monitor = BudgetMonitor::with_usage(store, usage, Duration::from_millis(100)).unwrap();
    monitor
        .run(vec![agent(
            "tok1",
            "tok1-agent",
            budget,
            // started just now, so duration can't be what trips it
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )])
        .await;

    let status = child.wait().unwrap();
    assert!(
        !status.success(),
        "monitor should have killed the over-token agent"
    );
}
