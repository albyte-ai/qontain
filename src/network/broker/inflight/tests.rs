use super::*;
use crate::state::budget_store::Reserve;
use crate::state::usage::UsageStore;
use rstest::rstest;
use std::sync::atomic::{AtomicU32, Ordering};

const AGENT: &str = "a";
const LIMIT: u32 = 2;
const ID: ReservationId = ReservationId(1);
/// Gives the shortest refresh period.
const SHORT_TTL: Duration = Duration::from_millis(4);
const DEADLINE: Duration = Duration::from_secs(5);
/// How long a test lets pass to see that nothing more happens.
const QUIET: Duration = Duration::from_millis(50);

/// A store that counts refreshes and knows the reservation for `known` of
/// them.
struct RefreshCounter {
    ttl: Duration,
    known: u32,
    refreshes: AtomicU32,
}

impl RefreshCounter {
    fn new(ttl: Duration, known: u32) -> Self {
        Self {
            ttl,
            known,
            refreshes: AtomicU32::new(0),
        }
    }

    fn refreshes(&self) -> u32 {
        self.refreshes.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl BudgetStore for RefreshCounter {
    fn try_reserve_egress(
        &self,
        _agent: &str,
        _budget: Option<&crate::spec::Budget>,
        _est_tokens: u64,
        _est_cost: f64,
    ) -> anyhow::Result<Reserve> {
        unreachable!("the refresher never reserves")
    }

    fn force_reserve_egress(
        &self,
        _agent: &str,
        _est_tokens: u64,
        _est_cost: f64,
    ) -> anyhow::Result<Reserve> {
        unreachable!("the refresher never reserves")
    }

    fn has_ceiling(&self) -> bool {
        false
    }

    fn refresh_egress(&self, agent: &str, id: ReservationId) -> bool {
        assert_eq!((agent, id), (AGENT, ID));
        self.refreshes.fetch_add(1, Ordering::SeqCst) < self.known
    }

    fn release_egress(&self, _agent: &str, _id: ReservationId) {
        unreachable!("the refresher never releases")
    }

    fn try_reserve_tool_call(
        &self,
        _agent: &str,
        _max_calls: Option<u64>,
    ) -> anyhow::Result<Reserve> {
        unreachable!("the refresher never reserves tool calls")
    }

    fn commit_tool_call(&self, _agent: &str, _id: ReservationId) {
        unreachable!("the refresher never commits")
    }

    fn release_tool_call(&self, _agent: &str, _id: ReservationId) {
        unreachable!("the refresher never releases")
    }

    fn reservation_ttl(&self) -> Duration {
        self.ttl
    }
}

fn broker_state(store: Arc<RefreshCounter>) -> (Arc<super::super::BrokerState>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let broker = super::super::EgressBroker::new_insecure_for_tests(usage).with_budget_store(store);
    (broker.state.clone(), dir)
}

async fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    while !condition() {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

#[test]
fn slots_are_capped_per_agent() {
    let in_flight = Arc::new(InFlight::default());
    let _a1 = in_flight.acquire(AGENT, LIMIT).unwrap();
    let _a2 = in_flight.acquire(AGENT, LIMIT).unwrap();
    assert!(in_flight.acquire(AGENT, LIMIT).is_none());
    assert_eq!(in_flight.count(AGENT), LIMIT, "a refusal takes no slot");
    let _b = in_flight.acquire("b", LIMIT).unwrap();
    assert_eq!(in_flight.count("b"), 1);
    assert_eq!(in_flight.count("nobody"), 0);
}

#[test]
fn a_dropped_slot_is_free_again_and_the_last_one_leaves_no_count_behind() {
    let in_flight = Arc::new(InFlight::default());
    let a1 = in_flight.acquire(AGENT, LIMIT).unwrap();
    let a2 = in_flight.acquire(AGENT, LIMIT).unwrap();
    drop(a1);
    assert_eq!(in_flight.count(AGENT), 1);
    let a3 = in_flight.acquire(AGENT, LIMIT).unwrap();
    drop(a2);
    drop(a3);
    assert!(in_flight.counts.lock().unwrap().is_empty());
}

#[test]
fn a_zero_limit_admits_nothing() {
    let in_flight = Arc::new(InFlight::default());
    assert!(in_flight.acquire(AGENT, 0).is_none());
    assert_eq!(in_flight.count(AGENT), 0);
}

#[test]
fn slots_keep_working_after_a_holder_of_the_lock_panicked() {
    let in_flight = Arc::new(InFlight::default());
    let slot = in_flight.acquire(AGENT, LIMIT).unwrap();
    let poisoner = in_flight.clone();
    std::thread::spawn(move || {
        let _held = poisoner.counts.lock().unwrap();
        panic!("poison the lock");
    })
    .join()
    .unwrap_err();
    assert!(in_flight.counts.is_poisoned());
    let other = in_flight.acquire(AGENT, LIMIT).unwrap();
    assert!(in_flight.acquire(AGENT, LIMIT).is_none());
    drop(slot);
    drop(other);
    assert_eq!(in_flight.count(AGENT), 0);
}

#[test]
fn dropping_a_slot_whose_count_is_gone_creates_none() {
    let in_flight = Arc::new(InFlight::default());
    let slot = in_flight.acquire(AGENT, LIMIT).unwrap();
    in_flight.counts.lock().unwrap().clear();
    drop(slot);
    assert!(in_flight.counts.lock().unwrap().is_empty());
}

#[rstest]
#[case::a_quarter_of_the_ttl(Duration::from_secs(60), Duration::from_secs(15))]
#[case::never_below_the_minimum(Duration::from_millis(2), MIN_REFRESH_INTERVAL)]
#[case::zero_ttl(Duration::ZERO, MIN_REFRESH_INTERVAL)]
fn a_reservation_is_refreshed_several_times_per_ttl(
    #[case] ttl: Duration,
    #[case] every: Duration,
) {
    assert_eq!(refresh_interval(&RefreshCounter::new(ttl, 0)), every);
}

#[tokio::test]
async fn a_reservation_is_refreshed_while_its_request_runs_and_no_longer_once_it_ends() {
    let store = Arc::new(RefreshCounter::new(SHORT_TTL, u32::MAX));
    let (state, _dir) = broker_state(store.clone());
    let refresher = Refresher::start(state, AGENT.into(), ID);
    wait_until("three refreshes", || store.refreshes() >= 3).await;
    drop(refresher);
    let at_drop = store.refreshes();
    tokio::time::sleep(QUIET).await;
    assert_eq!(store.refreshes(), at_drop, "refreshed after the drop");
}

#[tokio::test]
async fn refreshing_stops_once_the_store_no_longer_knows_the_reservation() {
    let store = Arc::new(RefreshCounter::new(SHORT_TTL, 1));
    let (state, _dir) = broker_state(store.clone());
    let refresher = Refresher::start(state, AGENT.into(), ID);
    wait_until("the refresher ends", || refresher.0.is_finished()).await;
    assert_eq!(
        store.refreshes(),
        2,
        "one refresh known, then the unknown one"
    );
}

#[tokio::test]
async fn the_first_refresh_waits_a_whole_period() {
    let store = Arc::new(RefreshCounter::new(Duration::from_secs(60), u32::MAX));
    let (state, _dir) = broker_state(store.clone());
    let _refresher = Refresher::start(state, AGENT.into(), ID);
    tokio::time::sleep(QUIET).await;
    assert_eq!(store.refreshes(), 0);
}
