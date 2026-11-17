//! Contract tests: admission ([`BudgetStore`]) over the local ledger and
//! over leases, and the lease store ([`LeaseBackend`]) in memory and, with
//! `budget-redis` and `QONTAIN_TEST_REDIS_URL`, in Redis.

use super::*;
use crate::spec::BudgetAction;
use crate::state::usage::RESERVATION_TTL_MS;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

fn budget(tokens: Option<u64>, cost: Option<f64>, calls: Option<u64>) -> Budget {
    Budget {
        max_tokens: tokens,
        max_cost_usd: cost,
        max_tool_calls: calls,
        on_exceed: BudgetAction::Stop,
        ..Budget::default()
    }
}

fn group() -> String {
    format!("test-{}", uuid::Uuid::new_v4().simple())
}

/// Every lease backend under test: memory, and Redis when configured.
fn backends() -> Vec<(&'static str, Arc<dyn LeaseBackend>)> {
    #[allow(unused_mut)]
    let mut all: Vec<(&'static str, Arc<dyn LeaseBackend>)> =
        vec![("memory", Arc::new(MemoryBackend::default()))];
    #[cfg(feature = "budget-redis")]
    if let Ok(url) = std::env::var("QONTAIN_TEST_REDIS_URL") {
        all.push((
            "redis",
            Arc::new(RedisBackend::new(&url, None, None).unwrap()),
        ));
    }
    #[cfg(feature = "budget-redis")]
    if let Some(backend) = tls_redis(true) {
        all.push(("rediss", Arc::new(backend)));
    }
    all
}

/// A TLS Redis that needs a password (QONTAIN_TEST_REDISS_URL and
/// QONTAIN_TEST_REDISS_PASSWORD), verified with the test CA; `right` picks
/// the password.
#[cfg(feature = "budget-redis")]
fn tls_redis(right: bool) -> Option<RedisBackend> {
    let url = std::env::var("QONTAIN_TEST_REDISS_URL").ok()?;
    let password = std::env::var("QONTAIN_TEST_REDISS_PASSWORD").ok()?;
    let ca = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tls/test-ca.pem"),
    )
    .unwrap();
    let password = if right {
        password
    } else {
        "wrong-password".into()
    };
    Some(RedisBackend::new(&url, Some(&password), Some(ca)).unwrap())
}

#[cfg(feature = "budget-redis")]
#[tokio::test]
async fn a_tls_store_with_the_wrong_password_or_ca_is_unreachable() {
    assert!(RedisBackend::new("http://store", None, None).is_err());
    let Some(wrong) = tls_redis(false) else {
        return;
    };
    let err = wrong
        .register(&group(), "a", &Limits::default(), "")
        .await
        .unwrap_err();
    assert!(!format!("{err:#}").contains("wrong-password"), "{err:#}");
    let url = std::env::var("QONTAIN_TEST_REDISS_URL").unwrap();
    let password = std::env::var("QONTAIN_TEST_REDISS_PASSWORD").unwrap();
    let system_roots = RedisBackend::new(&url, Some(&password), None).unwrap();
    assert!(
        system_roots
            .register(&group(), "a", &Limits::default(), "")
            .await
            .is_err(),
        "the test CA is not a system root"
    );
}

fn fast() -> LeaseOptions {
    LeaseOptions {
        ttl: Duration::from_millis(1500),
        report_every: Duration::from_millis(100),
        call_timeout: Duration::from_millis(500),
        ..LeaseOptions::default()
    }
}

async fn leased(
    backend: Arc<dyn LeaseBackend>,
    group: &str,
    broker: &str,
    dir: &tempfile::TempDir,
    budget: &Budget,
    options: LeaseOptions,
) -> LeasedBudgets {
    let local = UsageStore::with_path(dir.path().join(format!("{broker}.json"))).unwrap();
    let leased = LeasedBudgets::connect(
        backend,
        local,
        group,
        broker,
        "",
        options,
        None,
        Arc::new(AtomicBool::new(false)),
    )
    .await
    .unwrap();
    leased.register("a", Some(budget)).await.unwrap();
    leased.start();
    leased
}

async fn reserve(store: &dyn BudgetStore, budget: &Budget, tokens: u64, cost: f64) -> Reserve {
    reserve_waiting(store, "a", || {
        store.try_reserve_egress("a", Some(budget), tokens, cost)
    })
    .await
    .unwrap()
}

async fn tool_call(store: &dyn BudgetStore) -> Reserve {
    reserve_waiting(store, "a", || store.try_reserve_tool_call("a", Some(2)))
        .await
        .unwrap()
}

/// What admission promises whatever the store: within the budget, a
/// request is admitted; past it, refused; a release or a metered charge
/// moves the line.
async fn admission_contract(name: &str, store: &dyn BudgetStore, local: &UsageStore) {
    let b = budget(Some(1000), Some(1.0), Some(2));
    assert!(!store.has_ceiling(), "{name}");
    assert_eq!(
        store.reservation_ttl(),
        Duration::from_millis(RESERVATION_TTL_MS),
        "{name}"
    );
    let first = reserve(store, &b, 600, 0.01).await;
    let Reserve::Admitted(first) = first else {
        panic!("{name}: first request refused: {first:?}")
    };
    assert_eq!(
        reserve(store, &b, 600, 0.01).await,
        Reserve::Exhausted,
        "{name}: in-flight estimates count"
    );
    assert_eq!(
        reserve(store, &b, 1001, 0.0).await,
        Reserve::Exhausted,
        "{name}: an estimate past the budget"
    );
    assert!(
        store.refresh_egress("a", first),
        "{name}: a live reservation is refreshed"
    );
    store.release_egress("a", first);
    store.release_egress("a", first);
    assert!(
        !store.refresh_egress("a", first),
        "{name}: a released reservation is not held"
    );
    let Reserve::Admitted(second) = reserve(store, &b, 600, 0.01).await else {
        panic!("{name}: a release frees the estimate")
    };
    store.release_egress("a", second);
    local.record("a", 500, 0, 0.01, 0, 0).unwrap();
    store.charge_egress("a", 500, 0.01);
    assert_eq!(
        reserve(store, &b, 600, 0.01).await,
        Reserve::Exhausted,
        "{name}: metered usage counts"
    );
    assert!(
        matches!(reserve(store, &b, 400, 0.01).await, Reserve::Admitted(_)),
        "{name}: what is left can still be spent"
    );

    let Reserve::Admitted(call) = tool_call(store).await else {
        panic!("{name}: first tool call refused")
    };
    store.release_tool_call("a", call);
    let calls_before = local.current("a").tool_calls;
    for _ in 0..2 {
        let Reserve::Admitted(call) = tool_call(store).await else {
            panic!("{name}: tool call within max refused")
        };
        store.commit_tool_call("a", call);
    }
    assert_eq!(
        local.current("a").tool_calls,
        calls_before + 2,
        "{name}: committed calls are counted"
    );
    assert_eq!(
        tool_call(store).await,
        Reserve::Exhausted,
        "{name}: max_tool_calls"
    );
}

#[tokio::test]
async fn admission_contract_holds_for_the_ledger_and_for_leases() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = UsageStore::with_path(dir.path().join("ledger.json")).unwrap();
    admission_contract("ledger", &ledger, &ledger).await;
    assert_eq!(ledger.top_up_wait(), Duration::ZERO);
    assert!(!ledger.wait_for_budget("a", Duration::from_secs(1)).await);

    for (name, backend) in backends() {
        let b = budget(Some(1000), Some(1.0), Some(2));
        let store = leased(backend, &group(), "b1", &dir, &b, fast()).await;
        let local = UsageStore::with_path(dir.path().join("b1.json")).unwrap();
        admission_contract(name, &store, &local).await;
        store.shutdown().await;
    }
}

async fn egress(
    store: &dyn BudgetStore,
    agent: &str,
    budget: Option<&Budget>,
    cost: f64,
) -> Reserve {
    reserve_waiting(store, agent, || {
        store.try_reserve_egress(agent, budget, 1, cost)
    })
    .await
    .unwrap()
}

/// The aggregate cost ceiling ($1) over agents `a` (budgeted) and `b`
/// (not): every agent's estimates and spend count, and the request that
/// would pass it is refused as `CeilingReached`, even over budget.
async fn ceiling_contract(name: &str, store: &dyn BudgetStore, local: &UsageStore) {
    let generous = &budget(Some(1_000_000), Some(100.0), None);
    let egress = |agent, budget, cost| egress(store, agent, budget, cost);
    assert!(store.has_ceiling(), "{name}");
    let Reserve::Admitted(first) = egress("a", Some(generous), 0.6).await else {
        panic!("{name}: first request refused")
    };
    assert_eq!(
        egress("b", None, 0.6).await,
        Reserve::CeilingReached,
        "{name}: another agent's estimate counts"
    );
    store.release_egress("a", first);
    let Reserve::Admitted(second) = egress("b", None, 0.6).await else {
        panic!("{name}: a release frees the estimate")
    };
    local.record("b", 0, 0, 0.5, 0, 0).unwrap();
    store.charge_egress("b", 0, 0.5);
    store.release_egress("b", second);
    assert_eq!(
        egress("a", Some(generous), 0.6).await,
        Reserve::CeilingReached,
        "{name}: spend counts"
    );
    assert_eq!(
        store.force_reserve_egress("a", 1, 0.6).unwrap(),
        Reserve::CeilingReached,
        "{name}: over budget is not over the ceiling"
    );
    assert!(
        matches!(egress("a", Some(generous), 0.4).await, Reserve::Admitted(_)),
        "{name}: what is left can still be spent"
    );
    assert!(
        matches!(
            store.try_reserve_tool_call("b", None).unwrap(),
            Reserve::Admitted(_)
        ),
        "{name}: tool calls cost nothing"
    );
}

#[tokio::test]
async fn the_cost_ceiling_is_enforced_at_admission_by_the_ledger_and_by_leases() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = UsageStore::with_path(dir.path().join("ledger.json"))
        .unwrap()
        .with_cost_ceiling(["a", "b"], 1.0);
    ceiling_contract("ledger", &ledger, &ledger).await;

    for (name, backend) in backends() {
        let local = UsageStore::with_path(dir.path().join(format!("{name}.json"))).unwrap();
        let store = LeasedBudgets::connect(
            backend,
            UsageStore::with_path(dir.path().join(format!("{name}.json"))).unwrap(),
            &group(),
            "b1",
            "",
            fast(),
            Some(1.0),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();
        store
            .register("a", Some(&budget(Some(1_000_000), Some(100.0), None)))
            .await
            .unwrap();
        store.register("b", None).await.unwrap();
        store.start();
        ceiling_contract(name, &store, &local).await;
        store.shutdown().await;
    }
}

#[tokio::test]
async fn the_ledger_ceiling_follows_resets_and_expired_reservations() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("u.json");
    let writer = UsageStore::with_path(path.clone()).unwrap();
    writer.record("a", 0, 0, 0.9, 0, 0).unwrap();
    let ledger = UsageStore::with_path(path)
        .unwrap()
        .with_reservation_ttl(Duration::from_millis(100))
        .with_cost_ceiling(["a"], 1.0);
    assert_eq!(
        ledger.reserve_egress("a", None, 1, 0.2).unwrap(),
        Reserve::CeilingReached,
        "spend recorded before the ceiling counts"
    );
    ledger.reset("a").unwrap();
    let Reserve::Admitted(_leaked) = ledger.reserve_egress("a", None, 1, 0.9).unwrap() else {
        panic!("a reset frees the ceiling")
    };
    assert_eq!(
        ledger.reserve_egress("a", None, 1, 0.2).unwrap(),
        Reserve::CeilingReached
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        matches!(
            ledger.reserve_egress("a", None, 1, 0.2).unwrap(),
            Reserve::Admitted(_)
        ),
        "an expired reservation stops counting"
    );
    assert!(
        matches!(
            ledger.reserve_egress("other", None, 1, 5.0).unwrap(),
            Reserve::Admitted(_)
        ),
        "agents outside the ceiling are not counted"
    );
}

#[tokio::test]
async fn without_the_store_the_ceiling_lease_is_used_until_it_expires_then_refused() {
    let memory = Arc::new(MemoryBackend::default());
    let dir = tempfile::tempdir().unwrap();
    let store = LeasedBudgets::connect(
        memory.clone(),
        UsageStore::with_path(dir.path().join("b1.json")).unwrap(),
        &group(),
        "b1",
        "",
        fast(),
        Some(10.0),
        Arc::new(AtomicBool::new(false)),
    )
    .await
    .unwrap();
    store.register("b", None).await.unwrap();
    store.start();
    assert_eq!(store.lease(FLEET_BUDGET).unwrap().0.cost, 1.0);
    let egress = |cost| egress(&store, "b", None, cost);
    memory.set_unreachable(true);
    let cut = std::time::Instant::now();
    assert!(matches!(egress(0.1).await, Reserve::Admitted(_)));
    assert_eq!(
        egress(5.0).await,
        Reserve::Unavailable,
        "no top-up while the store is down"
    );
    let refused = loop {
        let at = cut.elapsed();
        if egress(0.01).await == Reserve::Unavailable {
            break at;
        }
        assert!(at <= fast().ttl, "admitted {at:?} after the store went");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(refused >= fast().ttl / 2, "refused too soon: {refused:?}");
    memory.set_unreachable(false);
    store.shutdown().await;
}

#[tokio::test]
async fn registration_creates_joins_refuses_other_limits_and_resets_on_a_new_run() {
    for (name, store) in backends() {
        let g = group();
        let limits = Limits::of(&budget(Some(100), Some(0.5), None));
        let register = |limits: Limits, run: &'static str| {
            let store = store.clone();
            let g = g.clone();
            async move { store.register(&g, "a", &limits, run).await.unwrap() }
        };
        assert_eq!(
            register(limits, "r1").await,
            Registration::Created,
            "{name}"
        );
        assert_eq!(register(limits, "r1").await, Registration::Joined, "{name}");
        let other = Limits::of(&budget(Some(200), Some(0.5), None));
        assert_eq!(
            register(other, "r1").await,
            Registration::Mismatch(limits),
            "{name}"
        );
        let report = |run: &'static str, used: u64| Report {
            broker: "b1",
            run,
            used: Amounts {
                tokens: used,
                ..Amounts::default()
            },
            want: Amounts::default(),
            ttl: Duration::from_secs(30),
            slice: 0.1,
            release: false,
            fleet_ceiling: None,
            fleet_spend: true,
        };
        let state = store
            .report(&g, "a", &report("r1", 0))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(state.lease.tokens, 10, "{name}: the slice is 10%");
        store.report(&g, "a", &report("r1", 7)).await.unwrap();
        assert_eq!(register(other, "r2").await, Registration::Reset, "{name}");
        assert!(
            store
                .report(&g, "a", &report("r1", 1))
                .await
                .unwrap()
                .is_none(),
            "{name}: a report from the old run"
        );
        let state = store
            .report(&g, "a", &report("r2", 0))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            state.committed,
            Amounts::default(),
            "{name}: counters reset"
        );
        assert_eq!(state.lease.tokens, 20, "{name}: the new run's limit");
    }
}

#[tokio::test]
async fn leases_are_carved_from_what_is_left_and_expire_or_return() {
    for (name, store) in backends() {
        let g = group();
        let limits = Limits::of(&budget(Some(1000), Some(10.0), Some(5)));
        store.register(&g, "a", &limits, "").await.unwrap();
        let report = |broker: &'static str, used: Amounts, want: Amounts, release, ttl_ms| Report {
            broker,
            run: "",
            used,
            want,
            ttl: Duration::from_millis(ttl_ms),
            slice: 0.5,
            release,
            fleet_ceiling: None,
            fleet_spend: true,
        };
        let none = Amounts::default();
        let s1 = store
            .report(&g, "a", &report("b1", none, none, false, 30_000))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s1.lease.tokens, 500, "{name}: half of all with one broker");
        assert_eq!(s1.lease.tool_calls, 2, "{name}: whole calls");
        assert!((s1.lease.cost - 5.0).abs() < 1e-9, "{name}");
        let s2 = store
            .report(&g, "a", &report("b2", none, none, false, 300))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s2.lease.tokens, 125, "{name}: (1000-500) / (2*2)");
        assert_eq!(s2.brokers, 2, "{name}");

        let want = Amounts {
            tokens: 10_000,
            ..none
        };
        let s3 = store
            .report(&g, "a", &report("b3", none, want, false, 30_000))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            s3.lease.tokens, 375,
            "{name}: a large want gets what is left"
        );
        let s3 = store
            .report(&g, "a", &report("b3", none, want, false, 30_000))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            s3.lease.tokens, 375,
            "{name}: leases never exceed the limit"
        );

        tokio::time::sleep(Duration::from_millis(400)).await;
        let s3 = store
            .report(&g, "a", &report("b3", none, want, false, 30_000))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s3.lease.tokens, 500, "{name}: b2's expired lease went back");
        assert_eq!(s3.brokers, 2, "{name}");

        let used = Amounts {
            tokens: 400,
            cost: 1.0,
            tool_calls: 1,
        };
        let s1 = store
            .report(&g, "a", &report("b1", used, none, true, 30_000))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s1.lease, none, "{name}: returned");
        assert_eq!(s1.committed, used, "{name}");
        let s3 = store
            .report(&g, "a", &report("b3", none, want, false, 30_000))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s3.lease.tokens, 600, "{name}: all that is left");
        assert_eq!(s3.brokers, 1, "{name}");

        let overrun = Amounts {
            tokens: 700,
            ..none
        };
        let s3 = store
            .report(&g, "a", &report("b3", overrun, want, false, 30_000))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s3.lease.tokens, 0, "{name}: nothing left after an overrun");
        assert_eq!(
            s3.committed.tokens, 1100,
            "{name}: the overrun is committed"
        );
    }
}

#[tokio::test]
async fn the_fleet_breaker_trips_at_the_ceiling_and_is_shared() {
    for (name, store) in backends() {
        let g = group();
        let f = store.register_fleet(&g, Some(1.0), "").await.unwrap();
        assert!(!f.tripped, "{name}");
        let err = store.register_fleet(&g, Some(2.0), "").await.unwrap_err();
        assert!(
            format!("{err:#}").contains("has 1, this broker 2"),
            "{name}: {err:#}"
        );
        store
            .register(&g, "a", &Limits::default(), "")
            .await
            .unwrap();
        let report = |cost: f64| Report {
            broker: "b1",
            run: "",
            used: Amounts {
                cost,
                ..Amounts::default()
            },
            want: Amounts::default(),
            ttl: Duration::from_secs(30),
            slice: 0.1,
            release: false,
            fleet_ceiling: Some(1.0),
            fleet_spend: true,
        };
        let s = store.report(&g, "a", &report(0.6)).await.unwrap().unwrap();
        assert!(!s.fleet.tripped, "{name}");
        assert_eq!(s.lease, Amounts::default(), "{name}: no limits, no lease");
        let s = store.report(&g, "a", &report(0.6)).await.unwrap().unwrap();
        assert!(s.fleet.tripped, "{name}: tripped in the committing update");
        assert!(
            s.fleet.generation > f.generation,
            "{name}: a trip is a new generation"
        );
        assert!((s.fleet.committed_cost - 1.2).abs() < 1e-9, "{name}");
        let reset = store.fleet(&g, Some(false)).await.unwrap();
        assert!(
            !reset.tripped && reset.generation > s.fleet.generation,
            "{name}"
        );
        let s = store.report(&g, "a", &report(0.0)).await.unwrap().unwrap();
        assert!(
            s.fleet.tripped,
            "{name}: still over the ceiling, trips again"
        );
        assert!(store.fleet(&g, None).await.unwrap().tripped, "{name}");
        let f = store.register_fleet(&g, None, "new-run").await.unwrap();
        assert!(
            !f.tripped && f.committed_cost == 0.0 && f.generation > s.fleet.generation,
            "{name}: a new run resets"
        );
    }
}

async fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(std::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn a_trip_or_reset_on_one_broker_reaches_the_others() {
    for (name, backend) in backends() {
        let dir = tempfile::tempdir().unwrap();
        let g = group();
        let mut brokers = Vec::new();
        for id in ["b1", "b2"] {
            let breaker = Arc::new(AtomicBool::new(false));
            let local = UsageStore::with_path(dir.path().join(format!("{id}.json"))).unwrap();
            let leased = LeasedBudgets::connect(
                backend.clone(),
                local,
                &g,
                id,
                "",
                fast(),
                None,
                breaker.clone(),
            )
            .await
            .unwrap();
            leased.register("a", None).await.unwrap();
            leased.start();
            brokers.push((leased, breaker));
        }
        brokers[0].1.store(true, Ordering::SeqCst);
        brokers[0].0.breaker_set(true);
        wait_until(name, || brokers[1].1.load(Ordering::SeqCst)).await;
        brokers[1].1.store(false, Ordering::SeqCst);
        brokers[1].0.breaker_set(false);
        wait_until(name, || !brokers[0].1.load(Ordering::SeqCst)).await;
        for (leased, _) in &brokers {
            leased.shutdown().await;
        }
    }
}

#[tokio::test]
async fn the_group_ceiling_trips_every_broker() {
    let backend: Arc<dyn LeaseBackend> = Arc::new(MemoryBackend::default());
    let dir = tempfile::tempdir().unwrap();
    let g = group();
    let mut brokers = Vec::new();
    for id in ["b1", "b2"] {
        let breaker = Arc::new(AtomicBool::new(false));
        let local = UsageStore::with_path(dir.path().join(format!("{id}.json"))).unwrap();
        let leased = LeasedBudgets::connect(
            backend.clone(),
            local,
            &g,
            id,
            "",
            fast(),
            Some(1.0),
            breaker.clone(),
        )
        .await
        .unwrap();
        leased.register("a", None).await.unwrap();
        leased.start();
        brokers.push((leased, breaker));
    }
    brokers[0].0.charge_egress("a", 10, 1.5);
    wait_until("both tripped", || {
        brokers.iter().all(|(_, b)| b.load(Ordering::SeqCst))
    })
    .await;
}

#[tokio::test]
async fn without_the_store_a_lease_is_used_until_it_expires_then_refused() {
    let memory = Arc::new(MemoryBackend::default());
    let dir = tempfile::tempdir().unwrap();
    let b = budget(Some(10_000), None, Some(100));
    let store = leased(memory.clone(), &group(), "b1", &dir, &b, fast()).await;
    let lease = store.lease("a").unwrap().0;
    assert_eq!(lease.tokens, 1000);

    memory.set_unreachable(true);
    let cut = std::time::Instant::now();
    assert!(matches!(
        reserve(&store, &b, 100, 0.0).await,
        Reserve::Admitted(_)
    ));
    assert_eq!(
        reserve(&store, &b, 5000, 0.0).await,
        Reserve::Unavailable,
        "no top-up while the store is down"
    );
    let refused = loop {
        let at = cut.elapsed();
        if reserve(&store, &b, 1, 0.0).await == Reserve::Unavailable {
            break at;
        }
        assert!(at <= fast().ttl, "admitted {at:?} after the store went");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(refused >= fast().ttl / 2, "refused too soon: {refused:?}");
    assert_eq!(
        reserve_waiting(&store, "a", || store.try_reserve_tool_call("a", None))
            .await
            .unwrap(),
        Reserve::Unavailable
    );

    memory.set_unreachable(false);
    wait_until("lease renewed", || {
        store
            .try_reserve_egress("a", Some(&b), 1, 0.0)
            .is_ok_and(|r| matches!(r, Reserve::Admitted(_)))
    })
    .await;
    store.shutdown().await;
}

#[tokio::test]
async fn on_store_loss_local_admits_against_the_whole_budget() {
    let memory = Arc::new(MemoryBackend::default());
    let dir = tempfile::tempdir().unwrap();
    let b = budget(Some(10_000), None, None);
    let options = LeaseOptions {
        on_store_loss: StoreLoss::Local,
        ..fast()
    };
    let store = leased(memory.clone(), &group(), "b1", &dir, &b, options).await;
    store.charge_egress("a", 2000, 0.0);
    wait_until("usage reported", || {
        store.lease("a").unwrap().1.tokens == 2000
    })
    .await;
    memory.set_unreachable(true);
    tokio::time::sleep(fast().ttl + Duration::from_millis(200)).await;
    let Reserve::Admitted(_) = reserve(&store, &b, 7000, 0.0).await else {
        panic!("local fallback refused within the budget")
    };
    assert_eq!(
        reserve(&store, &b, 1001, 0.0).await,
        Reserve::Exhausted,
        "the whole budget still binds"
    );
}

#[tokio::test]
async fn a_report_from_a_superseded_run_refuses_the_agent() {
    let memory = Arc::new(MemoryBackend::default());
    let dir = tempfile::tempdir().unwrap();
    let g = group();
    let b = budget(Some(10_000), None, None);
    let store = leased(memory.clone(), &g, "b1", &dir, &b, fast()).await;
    memory
        .register(&g, "a", &Limits::of(&b), "next")
        .await
        .unwrap();
    wait_until("refused", || {
        store
            .try_reserve_egress("a", Some(&b), 1, 0.0)
            .is_ok_and(|r| r == Reserve::Unavailable)
    })
    .await;
    let other = LeasedBudgets::connect(
        memory.clone(),
        UsageStore::with_path(dir.path().join("b2.json")).unwrap(),
        &g,
        "b2",
        "next",
        fast(),
        None,
        Arc::new(AtomicBool::new(false)),
    )
    .await
    .unwrap();
    let err = other
        .register("a", Some(&budget(Some(5), None, None)))
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("max_tokens=10000"), "{err:#}");
    assert_eq!(
        other
            .try_reserve_egress("nobody", Some(&b), 1, 0.0)
            .unwrap(),
        Reserve::Unavailable,
        "an agent never registered"
    );
}

#[test]
fn group_names_cannot_reach_other_keys() {
    assert!(validate_group("research-prod.v2").is_ok());
    for bad in ["", "a/b", "a b", &"x".repeat(129)] {
        assert!(validate_group(bad).is_err(), "{bad:?}");
    }
    assert_eq!(budget_key("g", "a"), "qontain/g/a");
    let limits = Limits {
        tokens: Some(5),
        cost: Some(0.25),
        tool_calls: None,
    };
    assert_eq!(Limits::decode(&limits.encode()), limits);
    assert_eq!(
        limits.to_string(),
        "max_tokens=5, max_cost_usd=0.25, max_tool_calls=unlimited"
    );
}
