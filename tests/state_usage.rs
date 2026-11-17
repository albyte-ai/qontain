mod common;

use common::copy_state_fixture;
use qontain::state::usage::UsageStore;

fn store() -> (UsageStore, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    (store, dir)
}

#[test]
fn unknown_agent_has_zero_usage() {
    let (store, _dir) = store();
    let usage = store.get("nobody").unwrap();
    assert_eq!(usage.total_tokens(), 0);
    assert_eq!(usage.requests, 0);
    assert_eq!(usage.cost_usd, 0.0);
}

#[test]
fn record_accumulates_across_calls() {
    let (store, _dir) = store();
    store.record("agent-a", 100, 50, 0.01, 1024, 256).unwrap();
    store.record("agent-a", 200, 100, 0.02, 2048, 512).unwrap();

    let usage = store.get("agent-a").unwrap();
    assert_eq!(usage.prompt_tokens, 300);
    assert_eq!(usage.completion_tokens, 150);
    assert_eq!(usage.total_tokens(), 450);
    assert!((usage.cost_usd - 0.03).abs() < 1e-9);
    assert_eq!(usage.requests, 2);
    assert_eq!(usage.bytes_in, 3072);
    assert_eq!(usage.bytes_out, 768);
}

#[test]
fn agents_are_isolated() {
    let (store, _dir) = store();
    store.record("agent-a", 100, 0, 0.0, 0, 0).unwrap();
    store.record("agent-b", 999, 0, 0.0, 0, 0).unwrap();

    assert_eq!(store.get("agent-a").unwrap().prompt_tokens, 100);
    assert_eq!(store.get("agent-b").unwrap().prompt_tokens, 999);
}

#[test]
fn reset_clears_one_agent_only() {
    let (store, _dir) = store();
    store.record("agent-a", 100, 0, 0.0, 0, 0).unwrap();
    store.record("agent-b", 200, 0, 0.0, 0, 0).unwrap();

    store.reset("agent-a").unwrap();
    assert_eq!(store.get("agent-a").unwrap().total_tokens(), 0);
    assert_eq!(store.get("agent-b").unwrap().prompt_tokens, 200);
}

#[test]
fn usage_persists_across_store_instances() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("usage.json");

    UsageStore::with_path(path.clone())
        .unwrap()
        .record("survivor", 42, 8, 0.001, 10, 20)
        .unwrap();

    let reopened = UsageStore::with_path(path).unwrap();
    let usage = reopened.get("survivor").unwrap();
    assert_eq!(usage.total_tokens(), 50);
    assert_eq!(usage.requests, 1);
}

#[test]
fn a_corrupt_usage_file_is_reported_once_then_moved_aside() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("usage.json");
    std::fs::write(&path, "not json {{{").unwrap();

    let store = UsageStore::with_path(path.clone()).unwrap();
    assert!(store.get("anyone").is_err());
    assert_eq!(
        std::fs::read_to_string(dir.path().join("usage.json.corrupt")).unwrap(),
        "not json {{{"
    );
    // Later requests work again instead of failing forever.
    assert_eq!(store.get("anyone").unwrap().total_tokens(), 0);
    store.record("anyone", 1, 1, 0.0, 0, 0).unwrap();
    store.flush().unwrap();
    assert!(std::fs::read_to_string(&path).unwrap().contains("anyone"));
}

#[test]
fn changes_merge_with_what_other_processes_wrote() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("usage.json");
    let store = UsageStore::with_path(path.clone()).unwrap();
    store.record("mine", 10, 0, 0.0, 0, 0).unwrap();
    store.flush().unwrap();

    // Another process (sharing only the file) adds to "mine" and records
    // "theirs" in the meantime.
    std::fs::write(
        &path,
        r#"{"agents":{"mine":{"prompt_tokens":15,"completion_tokens":0,"cost_usd":0.0,"requests":2,"bytes_in":0,"bytes_out":0},
                      "theirs":{"prompt_tokens":7,"completion_tokens":0,"cost_usd":0.0,"requests":1,"bytes_in":0,"bytes_out":0}}}"#,
    )
    .unwrap();
    store.record("mine", 1, 0, 0.0, 0, 0).unwrap();
    store.flush().unwrap();

    let reread = UsageStore::with_path(path).unwrap();
    assert_eq!(reread.get("mine").unwrap().prompt_tokens, 16);
    assert_eq!(reread.get("mine").unwrap().requests, 3);
    assert_eq!(reread.get("theirs").unwrap().prompt_tokens, 7);
    assert_eq!(reread.all().unwrap().len(), 2);
}

#[tokio::test]
async fn recorded_usage_reaches_the_file_without_an_explicit_flush() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("usage.json");
    let store = UsageStore::with_path(path.clone()).unwrap();
    store.record("bg", 3, 4, 0.0, 0, 0).unwrap();
    // Readers in other processes see only the file.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if std::fs::read_to_string(&path).is_ok_and(|c| c.contains("\"bg\"")) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "usage never persisted"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

#[test]
fn reset_is_on_disk_when_it_returns() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("usage.json");
    let store = UsageStore::with_path(path.clone()).unwrap();
    store.record("a", 5, 0, 0.0, 0, 0).unwrap();
    store.flush().unwrap();
    store.reset("a").unwrap();
    assert!(!std::fs::read_to_string(&path).unwrap().contains("\"a\""));
    assert!(store.all().unwrap().is_empty());
}

#[test]
fn the_usage_file_is_private_to_the_user() {
    use std::os::unix::fs::PermissionsExt;
    let (store, dir) = store();
    store.record("a", 1, 0, 0.0, 0, 0).unwrap();
    store.flush().unwrap();
    let mode = std::fs::metadata(dir.path().join("usage.json"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_records_do_not_lose_updates() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("usage.json");

    let n = 50;
    let mut handles = Vec::new();
    for _ in 0..n {
        let p = path.clone();
        handles.push(tokio::task::spawn_blocking(move || {
            let store = UsageStore::with_path(p).unwrap();
            store.record("agent", 10, 5, 0.01, 100, 50).unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    let usage = UsageStore::with_path(path).unwrap().get("agent").unwrap();
    assert_eq!(usage.requests, n, "lost updates under concurrency");
    assert_eq!(usage.prompt_tokens, n * 10);
    assert_eq!(usage.completion_tokens, n * 5);
    assert_eq!(usage.bytes_in, n * 100);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_tool_calls_do_not_lose_updates() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("usage.json");

    let n = 40;
    let mut handles = Vec::new();
    for _ in 0..n {
        let p = path.clone();
        handles.push(tokio::task::spawn_blocking(move || {
            UsageStore::with_path(p)
                .unwrap()
                .record_tool_call("w")
                .unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    assert_eq!(
        UsageStore::with_path(path)
            .unwrap()
            .get("w")
            .unwrap()
            .tool_calls,
        n
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_tool_reservations_never_exceed_budget() {
    // Check-and-reserve is one step: concurrent calls never pass the check
    // together.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("usage.json");

    let max = 3u64;
    let attempts = 20;
    let admitted = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));

    let mut handles = Vec::new();
    for _ in 0..attempts {
        let p = path.clone();
        let a = admitted.clone();
        handles.push(tokio::task::spawn_blocking(move || {
            let store = UsageStore::with_path(p).unwrap();
            if let Some(id) = store.try_reserve_tool_call("agent", Some(max)).unwrap() {
                a.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                store.commit_tool_call("agent", id);
            }
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    assert_eq!(
        admitted.load(std::sync::atomic::Ordering::SeqCst),
        max,
        "admitted more calls than the budget allows"
    );
    assert_eq!(
        UsageStore::with_path(path)
            .unwrap()
            .get("agent")
            .unwrap()
            .tool_calls,
        max
    );
}

#[test]
fn reserve_with_no_max_always_admits() {
    let dir = tempfile::tempdir().unwrap();
    let store = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    for _ in 0..5 {
        let id = store.try_reserve_tool_call("a", None).unwrap().unwrap();
        store.commit_tool_call("a", id);
    }
    assert_eq!(store.get("a").unwrap().tool_calls, 5);
}

#[test]
fn a_released_tool_reservation_neither_counts_nor_holds_budget() {
    let (store, _dir) = store();
    let id = store.try_reserve_tool_call("a", Some(1)).unwrap().unwrap();
    // While in flight it holds the only call the budget allows.
    assert!(store.try_reserve_tool_call("a", Some(1)).unwrap().is_none());
    store.release_tool_call("a", id);
    assert_eq!(store.get("a").unwrap().tool_calls, 0);
    let id = store.try_reserve_tool_call("a", Some(1)).unwrap().unwrap();
    store.commit_tool_call("a", id);
    assert_eq!(store.get("a").unwrap().tool_calls, 1);
    assert!(store.try_reserve_tool_call("a", Some(1)).unwrap().is_none());
}

#[test]
fn current_and_v0_usage_load() {
    for (fixture, agent, tokens, tool_calls) in [
        ("current/usage.json", "researcher", 15900, 6),
        ("v0/usage.json", "legacy", 1000, 0),
    ] {
        let (_dir, path) = copy_state_fixture(fixture);
        let usage = UsageStore::with_path(path.clone()).unwrap();
        let got = usage.get(agent).unwrap();
        assert_eq!(got.total_tokens(), tokens, "{fixture}");
        assert_eq!(got.tool_calls, tool_calls, "{fixture}");
        assert!(got.cost_usd > 0.0, "{fixture}");
        assert!(path.exists(), "{fixture} was moved aside as corrupt");
    }
    let (_dir, path) = copy_state_fixture("current/usage.json");
    let all = UsageStore::with_path(path).unwrap().all().unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all["coder"].requests, 2);
}

#[test]
fn a_preloaded_store_answers_from_the_file_without_reading_it_again() {
    let (_dir, path) = copy_state_fixture("current/usage.json");
    let usage = UsageStore::with_path(path).unwrap();
    usage.preload().unwrap();
    assert_eq!(usage.current("researcher").total_tokens(), 15900);
}

#[test]
fn each_metered_response_in_a_period_counts_as_a_request() {
    let (store, _dir) = store();
    let day = qontain::spec::BudgetPeriod::Day;
    store.record_period("agent", day, 10, 5, 0.01);
    store.record_period("agent", day, 10, 5, 0.01);
    let usage = store.current_period("agent", day);
    assert_eq!((usage.requests, usage.total_tokens()), (2, 30));
}

#[test]
fn usage_written_today_is_read_back_by_a_fresh_store() {
    let (_dir, path) = copy_state_fixture("v0/usage.json");
    let usage = UsageStore::with_path(path.clone()).unwrap();
    usage.record("legacy", 10, 5, 0.001, 1, 1).unwrap();
    usage.record_tool_call("legacy").unwrap();
    usage.flush().unwrap();
    let on_disk: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(on_disk["agents"]["legacy"]["prompt_tokens"], 910);
    assert_eq!(on_disk["agents"]["legacy"]["tool_calls"], 1);
}

#[test]
fn a_failed_first_read_refuses_admission_instead_of_counting_from_zero() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("usage.json");
    let today = format!("agent@{}", qontain::spec::BudgetPeriod::Day.current_key());
    std::fs::write(
        &path,
        serde_json::json!({"agents": {}, "periods": {today: {
            "prompt_tokens": 900, "completion_tokens": 0, "cost_usd": 0.0,
            "requests": 1, "bytes_in": 0, "bytes_out": 0,
        }}})
        .to_string(),
    )
    .unwrap();
    let lock = dir.path().join("usage.lock");
    std::fs::create_dir(&lock).unwrap();
    let usage = UsageStore::with_path(path).unwrap();
    let day = Some(qontain::spec::BudgetPeriod::Day);
    assert!(
        usage
            .try_reserve_egress_in("agent", day, Some(1000), None, 500, 0.0)
            .is_err()
    );

    std::fs::remove_dir(&lock).unwrap();
    assert_eq!(
        usage
            .try_reserve_egress_in("agent", day, Some(1000), None, 500, 0.0)
            .unwrap(),
        None,
        "the 900 tokens already used today count"
    );
}

/// The budget admission invariant, over generated workloads: requests are
/// admitted on their estimates with at most `max_concurrent_requests` in
/// flight, so however their actual usage turns out, committed spend never
/// exceeds the ceiling by more than (concurrency cap) x (largest overrun of
/// an estimate). Requests that die leave their reservation to expire; they
/// never commit anything.
///
/// PROPTEST_CASES raises the number of cases (the nightly workflow does).
mod admission_bound {
    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestCaseError, TestRunner};
    use qontain::network::broker::{AgentPolicy, EgressBroker};
    use qontain::spec::Budget;
    use qontain::state::usage::{ReservationId, UsageStore};
    use std::net::SocketAddr;
    use std::time::Duration;

    fn cases(default: u32) -> u32 {
        std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    }

    /// Dollars per token, so a token overrun bounds the cost overrun.
    const RATE: f64 = 1e-6;

    #[derive(Debug, Clone)]
    struct Request {
        estimate: u64,
        /// Actual tokens are `estimate - under` or `estimate + over`.
        over: u64,
        under: u64,
    }

    #[derive(Debug, Clone)]
    enum Op {
        Start(Request),
        Finish(usize),
        Die(usize),
        Expire,
    }

    #[derive(Debug, Clone)]
    struct Workload {
        cap: usize,
        max_tokens: u64,
        max_cost: Option<f64>,
        max_over: u64,
        ops: Vec<Op>,
    }

    fn workload(expire: bool) -> impl Strategy<Value = Workload> {
        (1usize..8, 100u64..20_000, any::<bool>(), 0u64..400).prop_flat_map(
            move |(cap, max_tokens, with_cost, max_over)| {
                let request = (1..=max_tokens / 2 + 1, 0..=max_over, 0..=max_tokens / 2).prop_map(
                    |(estimate, over, under)| Request {
                        estimate,
                        over,
                        under: under.min(estimate),
                    },
                );
                let op = prop_oneof![
                    6 => request.prop_map(Op::Start),
                    4 => any::<usize>().prop_map(Op::Finish),
                    1 => any::<usize>().prop_map(Op::Die),
                ];
                let ops = prop::collection::vec(op, 1..60);
                let expire_at = if expire {
                    (0usize..60).boxed()
                } else {
                    Just(usize::MAX).boxed()
                };
                (ops, expire_at).prop_map(move |(mut ops, at)| {
                    if at != usize::MAX {
                        ops.insert(at.min(ops.len()), Op::Expire);
                    }
                    Workload {
                        cap,
                        max_tokens,
                        max_cost: with_cost.then_some(max_tokens as f64 * RATE * 0.75),
                        max_over,
                        ops,
                    }
                })
            },
        )
    }

    struct InFlight {
        id: ReservationId,
        request: Request,
        actual: u64,
    }

    /// Drive `UsageStore` the way the broker does: admit only below the
    /// concurrency cap, commit the actual usage then release the reservation,
    /// keep live reservations refreshed, and let dead ones expire.
    fn run_workload(w: &Workload, ttl: Duration) -> Result<(), TestCaseError> {
        // In a runtime, as in the broker, usage is written to disk in the
        // background instead of on every record.
        static RUNTIME: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
        let _runtime = RUNTIME
            .get_or_init(|| tokio::runtime::Runtime::new().unwrap())
            .enter();
        let dir = tempfile::tempdir().unwrap();
        let usage = UsageStore::with_path(dir.path().join("usage.json"))
            .unwrap()
            .with_reservation_ttl(ttl);
        let agent = "agent";
        let mut live: Vec<InFlight> = Vec::new();
        let mut dead: Vec<ReservationId> = Vec::new();
        let token_bound = w.max_tokens + w.cap as u64 * w.max_over;
        let cost_bound = w
            .max_cost
            .map(|c| c + w.cap as f64 * w.max_over as f64 * RATE);
        for op in &w.ops {
            match op {
                Op::Start(request) => {
                    if live.len() >= w.cap {
                        continue;
                    }
                    let reserved = usage
                        .try_reserve_egress(
                            agent,
                            Some(w.max_tokens),
                            w.max_cost,
                            request.estimate,
                            request.estimate as f64 * RATE,
                        )
                        .unwrap();
                    if let Some(id) = reserved {
                        let actual = if request.over > 0 {
                            request.estimate + request.over
                        } else {
                            request.estimate - request.under
                        };
                        live.push(InFlight {
                            id,
                            request: request.clone(),
                            actual,
                        });
                    }
                }
                Op::Finish(i) if !live.is_empty() => {
                    let done = live.remove(i % live.len());
                    prop_assert!(done.actual <= done.request.estimate + w.max_over);
                    usage
                        .record(
                            agent,
                            done.actual / 2,
                            done.actual - done.actual / 2,
                            done.actual as f64 * RATE,
                            0,
                            0,
                        )
                        .unwrap();
                    usage.release_egress(agent, done.id);
                }
                Op::Die(i) if !live.is_empty() => {
                    dead.push(live.remove(i % live.len()).id);
                }
                Op::Expire => {
                    let deadline = std::time::Instant::now() + ttl + ttl / 5;
                    while std::time::Instant::now() < deadline {
                        for request in &live {
                            prop_assert!(
                                usage.refresh_egress(agent, request.id),
                                "a live reservation expired"
                            );
                        }
                        std::thread::sleep(ttl / 10);
                    }
                    for id in dead.drain(..) {
                        prop_assert!(
                            !usage.refresh_egress(agent, id),
                            "a dead reservation outlived its TTL"
                        );
                    }
                }
                Op::Finish(_) | Op::Die(_) => {}
            }
            let spent = usage.current(agent);
            prop_assert!(
                spent.total_tokens() <= token_bound,
                "{} tokens > {} + {} x {}",
                spent.total_tokens(),
                w.max_tokens,
                w.cap,
                w.max_over
            );
            if let Some(bound) = cost_bound {
                prop_assert!(
                    spent.cost_usd <= bound + 1e-9,
                    "${} > ${bound}",
                    spent.cost_usd
                );
            }
        }
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: cases(256), ..ProptestConfig::default() })]

        #[test]
        fn committed_spend_stays_within_the_documented_bound(w in workload(false)) {
            run_workload(&w, Duration::from_secs(600))?;
        }
    }

    /// Each case waits out a reservation TTL, so it runs a sixteenth of the
    /// cases. (A runner of its own: proptest! lets PROPTEST_CASES override the
    /// configured count.)
    #[test]
    fn dead_reservations_expire_and_live_ones_do_not() {
        let mut runner = TestRunner::new(Config {
            cases: cases(256) / 16 + 1,
            failure_persistence: None,
            ..Config::default()
        });
        runner
            .run(&workload(true), |w| {
                run_workload(&w, Duration::from_millis(300))
            })
            .unwrap();
    }

    /// Answers with the request's own estimate (body bytes / 4 plus its
    /// `max_tokens`) plus the overrun the client asks for in `x-overrun`.
    async fn overrunning_upstream() -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new().route(
            "/v1/messages",
            axum::routing::post(
                |headers: axum::http::HeaderMap, body: axum::body::Bytes| async move {
                    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    let output = parsed["max_tokens"].as_u64().unwrap();
                    let over: u64 = headers["x-overrun"].to_str().unwrap().parse().unwrap();
                    let delay: u64 = headers["x-delay-ms"].to_str().unwrap().parse().unwrap();
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    let usage = serde_json::json!({
                        "model": "claude-sonnet-4-5",
                        "usage": {"input_tokens": body.len() / 4, "output_tokens": output + over},
                    });
                    ([("content-type", "application/json")], usage.to_string())
                },
            ),
        );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    }

    #[derive(Debug, Clone)]
    struct Burst {
        cap: u32,
        max_tokens: u64,
        max_over: u64,
        /// (max_tokens, overrun, delay ms) per request, all sent at once.
        requests: Vec<(u64, u64, u64)>,
    }

    fn burst() -> impl Strategy<Value = Burst> {
        (1u32..6, 500u64..5_000, 0u64..300).prop_flat_map(|(cap, max_tokens, max_over)| {
            let request = (1..max_tokens / 3, 0..=max_over, 0u64..20);
            prop::collection::vec(request, 1..40).prop_map(move |requests| Burst {
                cap,
                max_tokens,
                max_over,
                requests,
            })
        })
    }

    /// The same invariant through a live broker, with real concurrency.
    #[test]
    fn a_live_broker_never_overshoots_by_more_than_cap_times_overrun() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        let upstream = rt.block_on(overrunning_upstream());
        let mut runner = TestRunner::new(Config {
            cases: cases(256) / 8 + 1,
            failure_persistence: None,
            ..Config::default()
        });
        let case = std::sync::atomic::AtomicU64::new(0);
        runner
            .run(&burst(), |b| {
                let agent = format!(
                    "burst-{}",
                    case.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                );
                rt.block_on(async {
                    let dir = tempfile::tempdir().unwrap();
                    let path = dir.path().join("usage.json");
                    let broker = EgressBroker::new_insecure_for_tests(
                        UsageStore::with_path(path.clone()).unwrap(),
                    );
                    let budget: Budget = serde_json::from_value(serde_json::json!({
                        "max_tokens": b.max_tokens,
                        "max_concurrent_requests": b.cap,
                        "on_exceed": "stop",
                    }))
                    .unwrap();
                    broker
                        .try_register(AgentPolicy {
                            agent_name: agent.clone(),
                            source_ips: vec!["127.0.0.1".into()],
                            allowed_hosts: vec![format!("127.0.0.1:{}", upstream.port())],
                            budget: Some(budget),
                            ..Default::default()
                        })
                        .await
                        .unwrap();
                    let (addr, bound) = broker
                        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
                        .await
                        .unwrap();
                    let server = tokio::spawn(async move {
                        let _ = bound.serve().await;
                    });
                    let url = format!(
                        "http://{addr}/egress/127.0.0.1:{}/v1/messages",
                        upstream.port()
                    );
                    let client = reqwest::Client::new();
                    let sends = b.requests.iter().map(|(max_tokens, over, delay)| {
                        client
                            .post(&url)
                            .header("x-overrun", over.to_string())
                            .header("x-delay-ms", delay.to_string())
                            .body(format!(
                                r#"{{"model":"claude-sonnet-4-5","max_tokens":{max_tokens}}}"#
                            ))
                            .send()
                    });
                    let mut ok = 0;
                    for response in futures_util::future::join_all(sends).await {
                        let response = response.unwrap();
                        let status = response.status().as_u16();
                        let _ = response.bytes().await;
                        prop_assert!([200, 429].contains(&status), "status {status}");
                        ok += u64::from(status == 200);
                    }
                    // Metering finishes after the body has been relayed.
                    let usage = UsageStore::with_path(path).unwrap();
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                    while usage.current(&agent).requests < ok
                        && tokio::time::Instant::now() < deadline
                    {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    server.abort();
                    let spent = usage.current(&agent);
                    prop_assert_eq!(spent.requests, ok);
                    let bound = b.max_tokens + u64::from(b.cap) * b.max_over;
                    prop_assert!(
                        spent.total_tokens() <= bound,
                        "{} tokens > {} + {} x {}",
                        spent.total_tokens(),
                        b.max_tokens,
                        b.cap,
                        b.max_over
                    );
                    Ok(())
                })
            })
            .unwrap();
    }
}
