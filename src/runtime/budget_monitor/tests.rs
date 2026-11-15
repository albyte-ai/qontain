use super::*;
use crate::spec::BudgetPeriod;
use async_trait::async_trait;
use rstest::rstest;
use std::collections::VecDeque;

const TICK: Duration = Duration::from_millis(5);
const DEADLINE: Duration = Duration::from_secs(5);
const ID: &str = "docker-id";
const NAME: &str = "worker";

/// Answers `is_running` from a script (then "exited"), and records what
/// was asked of it.
#[derive(Default)]
struct FakeControl {
    running: Mutex<VecDeque<Result<bool, ()>>>,
    pausable: bool,
    stoppable: bool,
    log: Mutex<Vec<String>>,
}

impl FakeControl {
    fn answering(answers: impl IntoIterator<Item = Result<bool, ()>>) -> Self {
        Self {
            running: Mutex::new(answers.into_iter().collect()),
            stoppable: true,
            ..Default::default()
        }
    }

    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
}

#[async_trait]
impl AgentControl for FakeControl {
    async fn is_running(&self, id: &str) -> Result<bool> {
        assert_eq!(id, ID);
        let answer = self
            .running
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Ok(false));
        answer.map_err(|()| anyhow::anyhow!("daemon unreachable"))
    }

    async fn pause(&self, id: &str) -> Result<()> {
        self.log.lock().unwrap().push(format!("pause {id}"));
        anyhow::ensure!(self.pausable, "cannot pause");
        Ok(())
    }

    async fn stop(&self, id: &str) -> Result<()> {
        self.log.lock().unwrap().push(format!("stop {id}"));
        anyhow::ensure!(self.stoppable, "cannot stop");
        self.running.lock().unwrap().clear();
        Ok(())
    }
}

fn budget(action: BudgetAction) -> Budget {
    Budget {
        max_tokens: Some(1000),
        on_exceed: action,
        ..Default::default()
    }
}

fn agent(budget: Budget, started_secs_ago: u64) -> MonitoredAgent {
    MonitoredAgent {
        id: ID.into(),
        name: NAME.into(),
        budget,
        started_at: crate::runtime::now_secs() - started_secs_ago,
    }
}

struct Usage {
    store: UsageStore,
    dir: tempfile::TempDir,
}

fn usage(tokens: u64) -> Usage {
    crate::runtime::testing::trace_everything();
    let dir = tempfile::tempdir().unwrap();
    let store = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    if tokens > 0 {
        store.record(NAME, tokens, 0, 0.0, 0, 0).unwrap();
        store.flush().unwrap();
    }
    Usage { store, dir }
}

/// Run the monitor over one agent until it finishes; returns what it did.
async fn monitor(
    control: Arc<FakeControl>,
    usage: UsageStore,
    agent: MonitoredAgent,
) -> Vec<String> {
    let monitor = BudgetMonitor::new(control.clone(), usage, TICK);
    tokio::time::timeout(DEADLINE, monitor.run(vec![agent]))
        .await
        .expect("the monitor did not finish");
    control.log()
}

#[rstest]
#[case::stop(BudgetAction::Stop, false, &["stop docker-id"])]
#[case::pause(BudgetAction::Pause, true, &["pause docker-id"])]
#[case::pause_failing_stops_instead(BudgetAction::Pause, false, &["pause docker-id", "stop docker-id"])]
#[tokio::test]
async fn an_agent_over_budget_is_stopped_or_paused_once(
    #[case] action: BudgetAction,
    #[case] pausable: bool,
    #[case] expected: &[&str],
) {
    let control = Arc::new(FakeControl {
        pausable,
        ..FakeControl::answering([Ok(true), Ok(true), Ok(true)])
    });
    let log = monitor(control, usage(3000).store, agent(budget(action), 0)).await;
    assert_eq!(log, expected);
}

#[tokio::test]
async fn warn_only_leaves_the_agent_running_until_it_exits() {
    let control = Arc::new(FakeControl::answering([Ok(true), Ok(true)]));
    let log = monitor(
        control,
        usage(3000).store,
        agent(budget(BudgetAction::Warn), 0),
    )
    .await;
    assert!(log.is_empty(), "{log:?}");
}

#[tokio::test]
async fn an_agent_under_budget_is_left_alone() {
    let control = Arc::new(FakeControl::answering([Ok(true), Ok(true)]));
    let log = monitor(
        control,
        usage(10).store,
        agent(budget(BudgetAction::Stop), 0),
    )
    .await;
    assert!(log.is_empty(), "{log:?}");
}

#[tokio::test]
async fn an_agent_whose_state_is_unknown_is_still_watched() {
    let control = Arc::new(FakeControl::answering([Err(()), Err(()), Ok(true)]));
    let log = monitor(
        control.clone(),
        usage(3000).store,
        agent(budget(BudgetAction::Stop), 0),
    )
    .await;
    assert_eq!(log, ["stop docker-id"], "enforced once the agent answered");
}

#[tokio::test]
async fn an_agent_that_cannot_be_stopped_is_tried_again() {
    let control = Arc::new(FakeControl {
        stoppable: false,
        ..FakeControl::answering([Ok(true), Ok(true)])
    });
    let log = monitor(
        control,
        usage(3000).store,
        agent(budget(BudgetAction::Stop), 0),
    )
    .await;
    assert_eq!(log, ["stop docker-id", "stop docker-id"]);
}

#[tokio::test]
async fn duration_is_counted_from_the_start() {
    let control = Arc::new(FakeControl::answering([Ok(true)]));
    let over_time = Budget {
        max_duration_secs: Some(1),
        on_exceed: BudgetAction::Stop,
        ..Default::default()
    };
    let log = monitor(control, usage(0).store, agent(over_time, 100)).await;
    assert_eq!(log, ["stop docker-id"]);
}

#[tokio::test]
async fn a_period_budget_counts_spend_over_the_period_and_tool_calls_this_run() {
    let usage = usage(0);
    usage
        .store
        .record_period(NAME, BudgetPeriod::Day, 600, 600, 0.0);
    usage.store.record_tool_call(NAME).unwrap();
    usage.store.flush().unwrap();
    let periodic = Budget {
        period: Some(BudgetPeriod::Day),
        ..budget(BudgetAction::Stop)
    };
    let monitor = BudgetMonitor::new(Arc::new(FakeControl::default()), usage.store, TICK);
    let tracker = monitor.tracker(&agent(periodic, 0));
    assert_eq!(tracker.tokens_used, 1200);
    assert_eq!(tracker.tool_calls, 1);
}

#[tokio::test]
async fn unreadable_usage_counts_as_the_last_usage_seen_not_zero() {
    let usage = usage(3000);
    let monitor = BudgetMonitor::new(Arc::new(FakeControl::default()), usage.store, TICK);
    let watched = agent(
        Budget {
            period: Some(BudgetPeriod::Month),
            ..budget(BudgetAction::Stop)
        },
        0,
    );
    monitor
        .usage
        .record_period(NAME, BudgetPeriod::Month, 2000, 0, 0.0);
    let file = usage.dir.path().join("usage.json");
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    let tracker = monitor.tracker(&watched);
    assert_eq!(tracker.tokens_used, 2000, "the period this process saw");
    let mut unperiodic = watched.clone();
    unperiodic.budget.period = None;
    assert_eq!(monitor.tracker(&unperiodic).tokens_used, 3000);
}

#[tokio::test]
async fn a_spawned_monitor_finishes_when_its_agents_have_exited() {
    let monitor = BudgetMonitor::new(Arc::new(FakeControl::default()), usage(0).store, TICK);
    tokio::time::timeout(
        DEADLINE,
        spawn(monitor, vec![agent(budget(BudgetAction::Stop), 0)]),
    )
    .await
    .expect("the monitor did not finish")
    .unwrap();
}
