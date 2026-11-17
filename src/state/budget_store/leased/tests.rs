use super::*;
use crate::spec::BudgetAction;
use crate::state::budget_store::{LeaseState, MemoryBackend, reserve_waiting};
use rstest::rstest;

const GROUP: &str = "g";
const AGENT: &str = "a";
const TOKEN_LIMIT: u64 = 1000;
const NO_SCHEDULED_REPORT: Duration = Duration::from_secs(3600);
const FAST_REPORTS: Duration = Duration::from_millis(50);
const DEADLINE: Duration = Duration::from_secs(5);

fn options(report_every: Duration) -> LeaseOptions {
    LeaseOptions {
        report_every,
        top_up_wait: DEADLINE,
        ..LeaseOptions::default()
    }
}

fn token_budget() -> Budget {
    Budget {
        max_tokens: Some(TOKEN_LIMIT),
        on_exceed: BudgetAction::Stop,
        ..Budget::default()
    }
}

struct Broker {
    backend: Arc<MemoryBackend>,
    leased: LeasedBudgets,
    breaker: Arc<AtomicBool>,
    _dir: tempfile::TempDir,
}

async fn broker(report_every: Duration, ceiling: Option<f64>) -> Broker {
    let backend = Arc::new(MemoryBackend::default());
    let dir = tempfile::tempdir().unwrap();
    let breaker = Arc::new(AtomicBool::new(false));
    let leased = LeasedBudgets::connect(
        backend.clone(),
        UsageStore::with_path(dir.path().join("b1.json")).unwrap(),
        GROUP,
        "b1",
        "",
        options(report_every),
        ceiling,
        breaker.clone(),
    )
    .await
    .unwrap();
    Broker {
        backend,
        leased,
        breaker,
        _dir: dir,
    }
}

impl Broker {
    /// Start reporting and wait for the first scheduled round to finish,
    /// so later rounds run only when the broker asks for one.
    async fn start(&self) {
        self.leased.start();
        wait_until(|| *self.leased.shared.rounds.borrow() > 0).await;
    }

    /// What another broker joining now finds: the group's committed usage
    /// and how many brokers hold a lease.
    async fn seen_by_another_broker(&self) -> LeaseState {
        let report = Report {
            broker: "b2",
            run: "",
            used: Amounts::default(),
            want: Amounts::default(),
            ttl: DEFAULT_LEASE_TTL,
            slice: DEFAULT_LEASE_SLICE,
            release: false,
            fleet_ceiling: None,
            fleet_spend: true,
        };
        self.backend
            .report(GROUP, AGENT, &report)
            .await
            .unwrap()
            .unwrap()
    }
}

async fn wait_until(mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + DEADLINE;
    while !done() {
        assert!(Instant::now() < deadline, "timed out");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn tokens(tokens: u64) -> Amounts {
    Amounts {
        tokens,
        ..Amounts::default()
    }
}

#[test]
fn live_estimates_and_tool_calls_are_held_against_the_lease() {
    let now = 10 * RESERVATION_TTL_MS;
    let expired = now - RESERVATION_TTL_MS;
    let estimate = Amounts {
        tokens: 10,
        cost: 0.5,
        tool_calls: 0,
    };
    let mut lease = AgentLease {
        egress: HashMap::from([(1, (estimate, now)), (2, (estimate, expired))]),
        tools: HashMap::from([(3, now), (4, now), (5, expired)]),
        ..AgentLease::default()
    };
    assert_eq!(
        lease.reserved(now),
        Amounts {
            tool_calls: 2,
            ..estimate
        }
    );
    assert_eq!((lease.egress.len(), lease.tools.len()), (1, 2));
}

#[test]
fn a_lease_admits_nothing_from_the_moment_it_expires() {
    let until = Instant::now();
    let mut lease = AgentLease {
        lease: tokens(100),
        valid_until: Some(until),
        ..AgentLease::default()
    };
    assert!(lease.free(until, StoreLoss::Refuse).is_none());
    let before = until - Duration::from_millis(1);
    assert_eq!(
        lease.free(before, StoreLoss::Refuse),
        Some((tokens(100), false))
    );
}

fn limited(tokens: bool, cost: bool, tool_calls: bool) -> Limits {
    Limits {
        tokens: tokens.then_some(TOKEN_LIMIT),
        cost: cost.then_some(10.0),
        tool_calls: tool_calls.then_some(10),
    }
}

#[rstest]
#[case::most_tokens_spent(limited(true, false, false), tokens(100), tokens(80), true)]
#[case::three_quarters_of_the_tokens_spent(
    limited(true, false, false),
    tokens(100),
    tokens(75),
    false
)]
#[case::few_tokens_spent(limited(true, false, false), tokens(100), tokens(10), false)]
#[case::unlimited_tokens(limited(false, false, false), tokens(0), tokens(100), false)]
#[case::most_cost_spent(
    limited(false, true, false),
    Amounts { cost: 1.0, ..Amounts::default() },
    Amounts { cost: 0.8, ..Amounts::default() },
    true
)]
#[case::every_tool_call_spent(
    limited(false, false, true),
    Amounts { tool_calls: 4, ..Amounts::default() },
    Amounts { tool_calls: 4, ..Amounts::default() },
    true
)]
fn a_lease_runs_low_past_three_quarters_of_a_limited_amount(
    #[case] limits: Limits,
    #[case] lease: Amounts,
    #[case] unreported: Amounts,
    #[case] low: bool,
) {
    let mut lease = AgentLease {
        limits,
        lease,
        unreported,
        ..AgentLease::default()
    };
    assert_eq!(lease.running_low(), low);
}

#[tokio::test]
async fn shutting_down_commits_unreported_usage_and_returns_the_lease() {
    let b = broker(NO_SCHEDULED_REPORT, None).await;
    b.leased
        .register(AGENT, Some(&token_budget()))
        .await
        .unwrap();
    b.leased.charge_egress(AGENT, 100, 1.5);
    b.leased.shutdown().await;
    let seen = b.seen_by_another_broker().await;
    assert_eq!(seen.committed.tokens, 100);
    assert_eq!(seen.brokers, 1, "the lease was returned");
    assert_eq!(
        seen.fleet.committed_cost, 1.5,
        "the group's spend counts agents without a ceiling"
    );
}

#[tokio::test]
async fn a_crashed_broker_admits_nothing_and_keeps_its_lease_in_the_store() {
    let b = broker(NO_SCHEDULED_REPORT, None).await;
    b.leased
        .register(AGENT, Some(&token_budget()))
        .await
        .unwrap();
    b.leased.crash_for_tests();
    assert_eq!(
        b.leased.try_reserve_egress(AGENT, None, 1, 0.0).unwrap(),
        Reserve::Unavailable
    );
    assert_eq!(b.seen_by_another_broker().await.brokers, 2);
}

#[tokio::test]
async fn dropping_the_budgets_stops_their_reporting() {
    let b = broker(FAST_REPORTS, None).await;
    b.leased
        .register(AGENT, Some(&token_budget()))
        .await
        .unwrap();
    b.start().await;
    drop(b.leased);
    wait_until(|| Arc::strong_count(&b.backend) == 1).await;
}

#[tokio::test]
async fn a_request_waiting_for_a_top_up_gets_it_before_the_next_scheduled_report() {
    let b = broker(NO_SCHEDULED_REPORT, None).await;
    b.leased
        .register(AGENT, Some(&token_budget()))
        .await
        .unwrap();
    b.start().await;
    let reserve = || {
        b.leased
            .try_reserve_egress(AGENT, None, TOKEN_LIMIT / 2, 0.0)
    };
    assert_eq!(
        reserve().unwrap(),
        Reserve::Exhausted,
        "past the first lease"
    );
    let topped_up = reserve_waiting(&b.leased, AGENT, reserve).await.unwrap();
    assert!(matches!(topped_up, Reserve::Admitted(_)), "{topped_up:?}");
}

#[tokio::test]
async fn a_request_waiting_on_the_ceiling_tops_up_the_ceilings_lease() {
    let b = broker(NO_SCHEDULED_REPORT, Some(10.0)).await;
    b.leased.register(AGENT, None).await.unwrap();
    b.start().await;
    let reserve = || b.leased.try_reserve_egress(AGENT, None, 1, 5.0);
    let topped_up = reserve_waiting(&b.leased, AGENT, reserve).await.unwrap();
    assert!(matches!(topped_up, Reserve::Admitted(_)), "{topped_up:?}");
}

#[tokio::test]
async fn a_trip_in_the_store_reaches_a_broker_without_agents() {
    let b = broker(FAST_REPORTS, None).await;
    b.start().await;
    b.backend.fleet(GROUP, Some(true)).await.unwrap();
    wait_until(|| b.breaker.load(Ordering::SeqCst)).await;
}

#[tokio::test]
async fn a_routine_report_takes_the_usual_slice_whatever_is_in_flight() {
    let b = broker(NO_SCHEDULED_REPORT, None).await;
    b.leased
        .register(AGENT, Some(&token_budget()))
        .await
        .unwrap();
    let slice = b.leased.lease(AGENT).unwrap().0;
    let in_flight = (tokens(TOKEN_LIMIT / 2), now_ms());
    b.leased
        .shared
        .lock()
        .agents
        .get_mut(AGENT)
        .unwrap()
        .egress
        .insert(next_reservation_id(), in_flight);
    assert!(b.leased.shared.report(AGENT, false).await);
    assert_eq!(b.leased.lease(AGENT).unwrap().0, slice);
}
