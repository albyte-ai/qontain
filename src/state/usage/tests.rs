use super::*;

fn store() -> (UsageStore, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let s = UsageStore::with_path(dir.path().join("u.json")).unwrap();
    (s, dir)
}

#[test]
fn leaked_reservation_is_swept_after_ttl_freeing_budget() {
    let (s, _d) = store();
    let agent = "leaky";
    let first = s
        .try_reserve_egress(agent, Some(1000), None, 800, 0.0)
        .unwrap();
    assert!(first.is_some(), "first request admitted");
    assert!(
        s.try_reserve_egress(agent, Some(1000), None, 800, 0.0)
            .unwrap()
            .is_none(),
        "second request denied while first is in flight"
    );
    assert_eq!(s.reservation_count(agent), 1);

    s.age_reservations_for_test(agent);

    assert!(
        s.try_reserve_egress(agent, Some(1000), None, 800, 0.0)
            .unwrap()
            .is_some(),
        "stale reservation not swept, budget leaked"
    );
    assert_eq!(s.reservation_count(agent), 1);
}

#[test]
fn a_refreshed_reservation_outlives_the_ttl() {
    let dir = tempfile::tempdir().unwrap();
    let s = UsageStore::with_path(dir.path().join("u.json"))
        .unwrap()
        .with_reservation_ttl(std::time::Duration::from_millis(200));
    assert_eq!(s.reservation_ttl(), std::time::Duration::from_millis(200));
    let id = s
        .try_reserve_egress("a", Some(1000), None, 800, 0.0)
        .unwrap()
        .unwrap();
    for _ in 0..4 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(s.refresh_egress("a", id));
    }
    assert!(
        s.try_reserve_egress("a", Some(1000), None, 800, 0.0)
            .unwrap()
            .is_none(),
        "a refreshed reservation must keep counting"
    );
    std::thread::sleep(std::time::Duration::from_millis(250));
    assert!(
        !s.refresh_egress("a", id),
        "an expired reservation is not revived"
    );
    s.release_egress("a", id);
    assert!(!s.refresh_egress("a", id));
    assert!(!s.refresh_egress("nobody", id));
}

#[test]
fn a_request_whose_estimate_alone_exceeds_the_budget_is_denied() {
    let (s, _d) = store();
    assert!(
        s.try_reserve_egress("a", Some(1000), None, 1001, 0.0)
            .unwrap()
            .is_none()
    );
    assert!(
        s.try_reserve_egress("a", Some(1000), None, 1000, 0.0)
            .unwrap()
            .is_some()
    );
    assert!(
        s.try_reserve_egress("b", None, Some(1.0), 1, 1.5)
            .unwrap()
            .is_none()
    );
}

#[test]
fn double_and_lost_release_are_safe_noops() {
    let (s, _d) = store();
    let id = s
        .try_reserve_egress("a", Some(100_000), None, 10, 0.0)
        .unwrap()
        .unwrap();
    s.release_egress("a", id);
    s.release_egress("a", id);
    assert_eq!(s.reservation_count("a"), 0);
}

#[test]
fn independent_reservations_release_individually() {
    let (s, _d) = store();
    let id1 = s
        .try_reserve_egress("a", Some(100_000), None, 10, 0.0)
        .unwrap()
        .unwrap();
    let _id2 = s
        .try_reserve_egress("a", Some(100_000), None, 10, 0.0)
        .unwrap()
        .unwrap();
    s.release_egress("a", id1);
    assert_eq!(s.reservation_count("a"), 1);
}

#[test]
fn huge_reported_usage_saturates_instead_of_wrapping_under_the_budget() {
    let (s, _d) = store();
    s.record("a", u64::MAX, u64::MAX, f64::INFINITY, u64::MAX, 0)
        .unwrap();
    s.record("a", u64::MAX, 5, 1.0, u64::MAX, 0).unwrap();
    let usage = s.current("a");
    assert_eq!(usage.total_tokens(), u64::MAX);
    assert_eq!(usage.bytes_in, u64::MAX);
    assert!(usage.cost_usd.is_finite());
    assert!(
        s.try_reserve_egress("a", Some(u64::MAX - 1), None, u64::MAX, 0.0)
            .unwrap()
            .is_none()
    );
    assert!(
        s.try_reserve_egress("a", None, Some(1e300), 1, 0.0)
            .unwrap()
            .is_none()
    );
}

#[test]
fn period_usage_survives_a_run_reset_and_bounds_admission() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("u.json");
    let s = UsageStore::with_path(path.clone()).unwrap();
    let day = Some(BudgetPeriod::Day);
    s.record("a", 600, 0, 0.6, 0, 0).unwrap();
    s.record_period("a", BudgetPeriod::Day, 600, 0, 0.6);
    s.reset("a").unwrap();
    assert_eq!(s.current("a"), AgentUsage::default());
    assert_eq!(s.current_period("a", BudgetPeriod::Day).prompt_tokens, 600);
    assert_eq!(s.current_period("a", BudgetPeriod::Month).prompt_tokens, 0);
    assert!(
        s.try_reserve_egress_in("a", day, Some(1000), None, 500, 0.0)
            .unwrap()
            .is_none(),
        "the day's earlier run still counts"
    );
    assert!(
        s.try_reserve_egress("a", Some(1000), None, 500, 0.0)
            .unwrap()
            .is_some()
    );
    assert!(
        s.try_reserve_egress_in("a", day, None, Some(1.0), 1, 0.5)
            .unwrap()
            .is_none(),
        "reservations count against the period too"
    );

    let on_disk: UsageFile = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(on_disk.agents.is_empty());
    assert_eq!(on_disk.periods.len(), 1);
    assert!(s.all().unwrap().is_empty(), "periods are not agents");

    let stale = UsageFile {
        agents: HashMap::new(),
        periods: HashMap::from([(
            "a@day:2000-01-01".to_string(),
            AgentUsage {
                prompt_tokens: 1,
                ..Default::default()
            },
        )]),
    };
    let other = dir.path().join("v.json");
    std::fs::write(&other, serde_json::to_vec(&stale).unwrap()).unwrap();
    let v = UsageStore::with_path(other.clone()).unwrap();
    v.record_period("b", BudgetPeriod::Month, 1, 1, 0.0);
    v.flush().unwrap();
    let on_disk: UsageFile = serde_json::from_slice(&std::fs::read(&other).unwrap()).unwrap();
    assert_eq!(
        on_disk.periods.keys().collect::<Vec<_>>(),
        [&format!("b@{}", BudgetPeriod::Month.current_key())],
        "past periods are dropped"
    );
}

#[test]
fn a_failed_write_keeps_the_changes_for_the_next_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("u.json");
    let s = UsageStore::with_path(path.clone()).unwrap();
    // A directory where the file should be: every write fails.
    std::fs::create_dir(&path).unwrap();
    s.record("a", 1, 2, 0.5, 0, 0).unwrap();
    assert!(s.flush().is_err());
    s.record("a", 10, 0, 0.0, 0, 0).unwrap();
    assert_eq!(s.current("a").prompt_tokens, 11);

    std::fs::remove_dir(&path).unwrap();
    s.flush().unwrap();
    let on_disk: UsageFile = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(on_disk.agents["a"].prompt_tokens, 11);
    assert_eq!(on_disk.agents["a"].requests, 2);
}
