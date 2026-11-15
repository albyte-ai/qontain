//! Budget enforcement on recorded agent processes
//! (`src/runtime/budget_monitor.rs`), through a runtime over a state file.
//! HOME points at a temporary directory for this whole binary.

#[path = "common/runtime.rs"]
mod runtime_fixtures;

use qontain::runtime::budget_monitor::{BudgetMonitor, MonitoredAgent};
use qontain::spec::{Budget, BudgetAction};
use qontain::state::usage::UsageStore;
use qontain::state::{AgentState, StateStore};
use rstest::rstest;
use runtime_fixtures::{DEADLINE, isolated_home, sleeper};
use std::os::unix::process::ExitStatusExt;
use std::time::Duration;

const TICK: Duration = Duration::from_millis(20);

struct Fixture {
    store: StateStore,
    usage: UsageStore,
    _dir: tempfile::TempDir,
}

fn fixture() -> Fixture {
    isolated_home();
    let dir = tempfile::tempdir().unwrap();
    Fixture {
        store: StateStore::with_path(dir.path().join("state.json")).unwrap(),
        usage: UsageStore::with_path(dir.path().join("usage.json")).unwrap(),
        _dir: dir,
    }
}

fn register(store: &StateStore, name: &str, pid: u32) {
    store
        .register_agent(AgentState {
            id: name.into(),
            name: name.into(),
            image: "img".into(),
            pid,
            pid_start_time: qontain::runtime::process::ProcessIdentity::capture(pid).start_time,
            isolation: if pid == 0 { "docker" } else { "native" }.into(),
            ..Default::default()
        })
        .unwrap();
}

fn agent(name: &str, budget: Budget, started_secs_ago: u64) -> MonitoredAgent {
    MonitoredAgent {
        id: name.into(),
        name: name.into(),
        budget,
        started_at: qontain::runtime::now_secs() - started_secs_ago,
    }
}

fn over_time(action: BudgetAction) -> Budget {
    Budget {
        max_duration_secs: Some(1),
        on_exceed: action,
        ..Default::default()
    }
}

async fn run(monitor: BudgetMonitor, agent: MonitoredAgent) {
    tokio::time::timeout(DEADLINE, monitor.run(vec![agent]))
        .await
        .expect("the monitor did not finish");
}

#[tokio::test]
async fn an_agent_over_its_duration_is_killed() {
    let f = fixture();
    let mut child = sleeper("30");
    register(&f.store, "over", child.id());
    let monitor = BudgetMonitor::with_usage(f.store, f.usage, TICK).unwrap();
    run(monitor, agent("over", over_time(BudgetAction::Stop), 100)).await;
    assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
}

#[tokio::test]
async fn an_agent_over_its_tokens_is_killed_by_name_of_its_usage() {
    let f = fixture();
    let mut child = sleeper("30");
    register(&f.store, "tok", child.id());
    f.usage.record("tok", 3000, 0, 0.0, 0, 0).unwrap();
    let tokens = Budget {
        max_tokens: Some(1000),
        on_exceed: BudgetAction::Stop,
        ..Default::default()
    };
    let monitor = BudgetMonitor::with_usage(f.store, f.usage, TICK).unwrap();
    run(monitor, agent("tok", tokens, 0)).await;
    assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
}

/// The monitor exits once the only agent is paused: a paused agent no
/// longer counts as working, or it would be paused again forever.
#[tokio::test]
async fn an_agent_paused_over_budget_is_stopped_not_killed_and_the_monitor_ends() {
    let f = fixture();
    let mut child = sleeper("30");
    let pid = child.id();
    register(&f.store, "pausey", pid);
    let monitor = BudgetMonitor::with_interval(f.store, TICK).unwrap();
    run(
        monitor,
        agent("pausey", over_time(BudgetAction::Pause), 100),
    )
    .await;
    let state = qontain::runtime::process::proc_stat(pid).map(|s| s.state);
    assert_eq!(state, Some('T'), "stopped, not killed");
    child.kill().unwrap();
    child.wait().unwrap();
}

#[rstest]
#[case::docker_agent_without_a_daemon(0)]
#[case::dead_process(u32::MAX - 1)]
#[tokio::test]
async fn the_monitor_ends_when_no_agent_is_running_and_signals_nothing(#[case] pid: u32) {
    let f = fixture();
    register(&f.store, "gone", pid);
    let monitor = BudgetMonitor::with_usage(f.store, f.usage, TICK).unwrap();
    // Had pid 0 been signalled, this test's own process group would be.
    run(monitor, agent("gone", over_time(BudgetAction::Stop), 100)).await;
}

#[tokio::test]
async fn an_agent_under_budget_keeps_running() {
    let f = fixture();
    let mut child = sleeper("30");
    register(&f.store, "fine", child.id());
    let generous = Budget {
        max_duration_secs: Some(3600),
        on_exceed: BudgetAction::Stop,
        ..Default::default()
    };
    let monitor = BudgetMonitor::with_usage(f.store, f.usage, TICK).unwrap();
    let watched = tokio::time::timeout(TICK * 10, monitor.run(vec![agent("fine", generous, 0)]));
    assert!(watched.await.is_err(), "the monitor stopped watching");
    assert!(child.try_wait().unwrap().is_none(), "the agent was stopped");
    child.kill().unwrap();
    child.wait().unwrap();
}
