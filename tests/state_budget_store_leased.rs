//! Several brokers sharing one budget through a lease store, under random
//! request sizes, metering overruns, a broker crash and a store outage:
//! committed spend stays within the budget plus the documented bound, and
//! nothing is admitted once the store has been unreachable for longer than
//! the lease TTL. Runs on the in-process store always, and on Redis with
//! `--features budget-redis` and QONTAIN_TEST_REDIS_URL set.

mod common {
    pub mod logs;
}

use proptest::prelude::*;
use qontain::network::broker::{AgentPolicy, EgressBroker};
use qontain::spec::{Budget, BudgetAction};
use qontain::state::budget_store::{
    Amounts, BudgetStore, FLEET_BUDGET, LeaseBackend, LeaseOptions, LeasedBudgets, MemoryBackend,
    Report, Reserve,
};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const AGENT: &str = "agent";
const MAX_BODY: usize = 2000;

fn options() -> LeaseOptions {
    LeaseOptions {
        ttl: Duration::from_secs(2),
        report_every: Duration::from_millis(200),
        call_timeout: Duration::from_millis(500),
        ..LeaseOptions::default()
    }
}

/// xorshift64*, seeded per case.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) % n.max(1)
    }
}

/// claude-sonnet-4-5, nano-dollars per token.
const INPUT_NANO_USD: u64 = 3000;
const OUTPUT_NANO_USD: u64 = 15_000;

/// What the provider billed: tokens, and their cost in nano-dollars.
#[derive(Clone, Default)]
struct Billed {
    tokens: Arc<AtomicU64>,
    nano_usd: Arc<AtomicU64>,
}

/// A provider that bills more input than the broker estimates (up to
/// `overrun_pct` of the estimate) and counts every token it bills.
async fn upstream(overrun_pct: u64, seed: u64) -> (SocketAddr, Billed) {
    let billed = Billed::default();
    let rng = Arc::new(Mutex::new(Rng(seed | 1)));
    let counter = billed.clone();
    let app = axum::Router::new().route(
        "/v1/messages",
        axum::routing::post(move |body: axum::body::Bytes| {
            let billed = counter.clone();
            let rng = rng.clone();
            async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let max_output = request["max_tokens"].as_u64().unwrap();
                let estimated_input = body.len() as u64 / 4;
                let (over, output) = {
                    let mut rng = rng.lock().unwrap();
                    (
                        rng.below(estimated_input * overrun_pct / 100 + 1),
                        rng.below(max_output + 1),
                    )
                };
                let input = estimated_input + over;
                billed.tokens.fetch_add(input + output, Ordering::SeqCst);
                billed.nano_usd.fetch_add(
                    input * INPUT_NANO_USD + output * OUTPUT_NANO_USD,
                    Ordering::SeqCst,
                );
                (
                    [("content-type", "application/json")],
                    format!(
                        r#"{{"model":"claude-sonnet-4-5","usage":{{"input_tokens":{input},"output_tokens":{output}}}}}"#
                    ),
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (addr, billed)
}

/// How a case makes the store unreachable and back.
trait Outage: Send + Sync {
    fn set(&self, down: bool);
}

impl Outage for MemoryBackend {
    fn set(&self, down: bool) {
        self.set_unreachable(down);
    }
}

/// A TCP relay to the store that can be cut: open connections are dropped
/// and new ones refused, as a network partition would.
#[cfg_attr(not(feature = "budget-redis"), allow(dead_code))]
struct Relay {
    addr: SocketAddr,
    down: Arc<AtomicBool>,
    conns: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
}

#[cfg_attr(not(feature = "budget-redis"), allow(dead_code))]
impl Relay {
    async fn start(target: SocketAddr) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let down = Arc::new(AtomicBool::new(false));
        let conns: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>> = Arc::default();
        let (cut, held) = (down.clone(), conns.clone());
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                if cut.load(Ordering::SeqCst) {
                    continue;
                }
                held.lock().unwrap().push(tokio::spawn(async move {
                    if let Ok(mut server) = tokio::net::TcpStream::connect(target).await {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                    }
                }));
            }
        });
        Self { addr, down, conns }
    }
}

impl Outage for Relay {
    fn set(&self, down: bool) {
        self.down.store(down, Ordering::SeqCst);
        if down {
            for conn in self.conns.lock().unwrap().drain(..) {
                conn.abort();
            }
        }
    }
}

struct Broker {
    addr: SocketAddr,
    leased: Arc<LeasedBudgets>,
    serve: tokio::task::JoinHandle<()>,
    stop: Arc<AtomicBool>,
    breaker: Arc<AtomicBool>,
}

async fn broker(
    i: usize,
    backend: Arc<dyn LeaseBackend>,
    group: &str,
    budget: &Budget,
    ceiling: Option<f64>,
    upstream: SocketAddr,
    dir: &std::path::Path,
) -> Broker {
    let path = dir.join(format!("broker-{i}.json"));
    let broker = EgressBroker::new_insecure_for_tests(UsageStore::with_path(path.clone()).unwrap());
    let breaker = broker.breaker();
    let leased = Arc::new(
        LeasedBudgets::connect(
            backend,
            UsageStore::with_path(path).unwrap(),
            group,
            &format!("broker-{i}"),
            "",
            options(),
            ceiling,
            breaker.clone(),
        )
        .await
        .unwrap(),
    );
    leased.register(AGENT, Some(budget)).await.unwrap();
    let broker = broker.with_budget_store(leased.clone());
    broker
        .try_register(AgentPolicy {
            agent_name: AGENT.into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec![format!("127.0.0.1:{}", upstream.port())],
            budget: Some(budget.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
    leased.start();
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    Broker {
        addr,
        leased,
        serve: tokio::spawn(async move {
            let _ = bound.serve().await;
        }),
        stop: Arc::new(AtomicBool::new(false)),
        breaker,
    }
}

/// Responses by send time: (seconds since `start`, status).
type Log = Arc<Mutex<Vec<(Duration, u16)>>>;

/// Send requests through `broker` from `workers` tasks until it stops.
/// Requests name a model when `priced`, so their estimates use its price
/// and overruns cost money; otherwise they are priced at the highest rate.
fn drive(
    broker: &Broker,
    upstream: SocketAddr,
    workers: usize,
    seed: u64,
    start: Instant,
    log: &Log,
    priced: bool,
) {
    let url = format!(
        "http://{}/egress/127.0.0.1:{}/v1/messages",
        broker.addr,
        upstream.port()
    );
    for w in 0..workers {
        let (url, stop, log) = (url.clone(), broker.stop.clone(), log.clone());
        let mut rng = Rng(seed ^ ((w as u64 + 1) << 32) | 1);
        tokio::spawn(async move {
            let client = reqwest::Client::new();
            while !stop.load(Ordering::SeqCst) {
                let max_tokens = 50 + rng.below(450);
                let model = if priced {
                    r#""model":"claude-sonnet-4-5","#
                } else {
                    ""
                };
                let room = MAX_BODY - 140 - model.len();
                let pad = "x".repeat(100 + rng.below(room as u64) as usize);
                let body = format!(r#"{{{model}"max_tokens":{max_tokens},"pad":"{pad}"}}"#);
                assert!(body.len() <= MAX_BODY);
                let sent = start.elapsed();
                let status = match client.post(&url).body(body).send().await {
                    Ok(r) => {
                        let status = r.status().as_u16();
                        let _ = r.bytes().await;
                        status
                    }
                    Err(_) => 0,
                };
                log.lock().unwrap().push((sent, status));
                if status != 200 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        });
    }
}

async fn committed(backend: &dyn LeaseBackend, group: &str) -> Amounts {
    committed_of(backend, group, AGENT).await
}

/// Usage the group has committed on budget `name`, read without taking a
/// lease.
async fn committed_of(backend: &dyn LeaseBackend, group: &str, name: &str) -> Amounts {
    let observe = Report {
        broker: "observer",
        run: "",
        used: Amounts::default(),
        want: Amounts::default(),
        ttl: Duration::from_secs(1),
        slice: 0.0,
        release: true,
        fleet_ceiling: None,
        fleet_spend: true,
    };
    backend
        .report(group, name, &observe)
        .await
        .unwrap()
        .unwrap()
        .committed
}

#[derive(Debug, Clone)]
struct Case {
    brokers: usize,
    cap: u32,
    budget: u64,
    overrun_pct: u64,
    crash: bool,
    seed: u64,
}

async fn wait_for(what: &str, timeout: Duration, mut done: impl AsyncFnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !done().await {
        assert!(Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn run_case(case: Case, backend: Arc<dyn LeaseBackend>, outage: &dyn Outage) {
    let dir = tempfile::tempdir().unwrap();
    let group = format!("prop-{}", uuid::Uuid::new_v4().simple());
    let budget = Budget {
        max_tokens: Some(case.budget),
        max_concurrent_requests: Some(case.cap),
        on_exceed: BudgetAction::Stop,
        ..Budget::default()
    };
    let (up, billed) = upstream(case.overrun_pct, case.seed).await;
    let billed = billed.tokens;
    let mut brokers = Vec::new();
    for i in 0..case.brokers {
        brokers.push(broker(i, backend.clone(), &group, &budget, None, up, dir.path()).await);
    }
    let start = Instant::now();
    let log: Log = Arc::default();
    for (i, b) in brokers.iter().enumerate() {
        drive(
            b,
            up,
            case.cap as usize + 1,
            case.seed ^ i as u64,
            start,
            &log,
            false,
        );
    }
    let spent = |share: f64| {
        let backend = backend.clone();
        let group = group.clone();
        async move || committed(&*backend, &group).await.tokens as f64 >= case.budget as f64 * share
    };

    // A broker dies holding its lease and unreported usage.
    wait_for(
        "spend before the crash",
        Duration::from_secs(20),
        spent(0.15),
    )
    .await;
    if case.crash {
        brokers[0].stop.store(true, Ordering::SeqCst);
        brokers[0].leased.crash_for_tests();
        brokers[0].serve.abort();
    }
    wait_for(
        "spend before the outage",
        Duration::from_secs(20),
        spent(0.35),
    )
    .await;

    // The store goes away for longer than the lease TTL.
    let cut = start.elapsed();
    outage.set(true);
    tokio::time::sleep(options().ttl + Duration::from_millis(600)).await;
    outage.set(false);
    let restored = start.elapsed();
    let expired = cut + options().ttl;
    {
        let log = log.lock().unwrap();
        let late: Vec<_> = log
            .iter()
            .filter(|(sent, status)| *status == 200 && *sent > expired && *sent < restored)
            .collect();
        assert!(
            late.is_empty(),
            "{case:?}: admitted after the TTL: {late:?}"
        );
        assert!(
            log.iter()
                .any(|(sent, status)| *status == 503 && *sent > expired && *sent < restored),
            "{case:?}: nothing refused during the outage"
        );
    }

    // Spend the rest: until every live broker has refused for a while.
    let mut quiet_since = Instant::now();
    let mut seen = 0;
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let log = log.lock().unwrap();
        if log[seen..].iter().any(|(_, status)| *status == 200) {
            quiet_since = Instant::now();
        }
        seen = log.len();
        if quiet_since.elapsed() > options().ttl + Duration::from_millis(500) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{case:?}: the budget never ran out"
        );
    }
    for b in &brokers {
        b.stop.store(true, Ordering::SeqCst);
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    for b in brokers.iter().skip(usize::from(case.crash)) {
        b.leased.shutdown().await;
        b.serve.abort();
    }

    let committed = committed(&*backend, &group).await.tokens;
    let billed = billed.load(Ordering::SeqCst);
    let max_estimate = MAX_BODY as u64 / 4 + 500;
    let max_overrun = MAX_BODY as u64 / 4 * case.overrun_pct / 100;
    // docs/operations.md: N brokers x max_concurrent_requests x the largest
    // overrun of one request's estimate.
    let bound = case.brokers as u64 * u64::from(case.cap) * max_overrun;
    // A dead broker's unreported usage is lost from the count, at most its
    // lease (a slice, or what its waiting requests needed) plus overruns.
    let lost = if case.crash {
        (case.budget / 10).max((u64::from(case.cap) + 1) * max_estimate)
            + u64::from(case.cap) * max_overrun
    } else {
        0
    };
    eprintln!(
        "{case:?}: budget {} committed {committed} billed {billed} bound {bound} lost<= {lost}",
        case.budget
    );
    assert!(
        committed <= case.budget + bound,
        "{case:?}: committed {committed} > budget {} + bound {bound}",
        case.budget
    );
    assert!(
        billed <= case.budget + bound + lost,
        "{case:?}: billed {billed} > budget {} + bound {bound} + lost {lost}",
        case.budget
    );
    if !case.crash {
        assert_eq!(
            billed, committed,
            "{case:?}: every billed token is committed"
        );
    }
    assert!(
        billed as f64 >= case.budget as f64 * 0.8,
        "{case:?}: only {billed} of {} spent",
        case.budget
    );
}

#[derive(Debug, Clone)]
struct CeilingCase {
    brokers: usize,
    cap: u32,
    /// Dollars.
    ceiling: f64,
    overrun_pct: u64,
    seed: u64,
}

/// N brokers drive an agent with no spend limit past the group's cost
/// ceiling: committed spend stays within the ceiling plus the bound, the
/// ceiling is reached, and every broker ends up tripped.
async fn run_ceiling_case(case: CeilingCase, backend: Arc<dyn LeaseBackend>) {
    let dir = tempfile::tempdir().unwrap();
    let group = format!("prop-{}", uuid::Uuid::new_v4().simple());
    let budget = Budget {
        max_concurrent_requests: Some(case.cap),
        ..Budget::default()
    };
    let (up, billed) = upstream(case.overrun_pct, case.seed).await;
    let mut brokers = Vec::new();
    for i in 0..case.brokers {
        let b = broker(
            i,
            backend.clone(),
            &group,
            &budget,
            Some(case.ceiling),
            up,
            dir.path(),
        )
        .await;
        brokers.push(b);
    }
    let start = Instant::now();
    let log: Log = Arc::default();
    for (i, b) in brokers.iter().enumerate() {
        let workers = case.cap as usize + 1;
        drive(b, up, workers, case.seed ^ i as u64, start, &log, true);
    }
    wait_for(
        "every broker tripped",
        Duration::from_secs(60),
        async || brokers.iter().all(|b| b.breaker.load(Ordering::SeqCst)),
    )
    .await;
    for b in &brokers {
        b.stop.store(true, Ordering::SeqCst);
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    let client = reqwest::Client::new();
    for b in &brokers {
        let url = format!(
            "http://{}/egress/127.0.0.1:{}/v1/messages",
            b.addr,
            up.port()
        );
        let r = client.post(&url).body(r#"{"max_tokens":1}"#).send().await;
        assert_eq!(r.unwrap().status().as_u16(), 503, "{case:?}: tripped");
        b.leased.shutdown().await;
        b.serve.abort();
    }

    let committed = backend.fleet(&group, None).await.unwrap().committed_cost;
    let leased = committed_of(&*backend, &group, FLEET_BUDGET).await.cost;
    let billed = billed.nano_usd.load(Ordering::SeqCst) as f64 / 1e9;
    let max_overrun = (MAX_BODY as u64 / 4 * case.overrun_pct / 100 * INPUT_NANO_USD) as f64 / 1e9;
    // docs/operations.md: N brokers x every agent's max_concurrent_requests
    // x the largest overrun of one request's estimate.
    let bound = case.brokers as f64 * f64::from(case.cap) * max_overrun;
    let statuses = log.lock().unwrap().iter().fold(
        std::collections::BTreeMap::<u16, usize>::new(),
        |mut m, (_, s)| {
            *m.entry(*s).or_default() += 1;
            m
        },
    );
    eprintln!(
        "{case:?}: ceiling {} committed {committed} (lease budget {leased}) billed {billed} \
         bound {bound} statuses {statuses:?}",
        case.ceiling
    );
    assert!(
        committed <= case.ceiling + bound,
        "{case:?}: committed {committed} > ceiling {} + bound {bound}",
        case.ceiling
    );
    assert!(
        (billed - committed).abs() < 1e-6 && (leased - committed).abs() < 1e-6,
        "{case:?}: billed {billed}, committed {committed}, lease budget {leased}"
    );
    assert!(
        billed >= case.ceiling * 0.5,
        "{case:?}: only {billed} of {} spent",
        case.ceiling
    );
}

fn ceiling_case() -> impl Strategy<Value = CeilingCase> {
    (2usize..=4, 1u32..=4, 0.5f64..1.5, 0u64..=100, any::<u64>()).prop_map(
        |(brokers, cap, ceiling, overrun_pct, seed)| CeilingCase {
            brokers,
            cap,
            ceiling,
            overrun_pct,
            seed,
        },
    )
}

/// A broker on an in-process store that reports every tenth of its
/// lease TTL, so an outage spans several failed reports.
async fn logging_broker(
    memory: &Arc<MemoryBackend>,
    group: &str,
) -> (LeasedBudgets, Arc<AtomicBool>) {
    let dir = tempfile::tempdir().unwrap();
    let breaker = Arc::new(AtomicBool::new(false));
    let ttl = Duration::from_millis(600);
    let leased = LeasedBudgets::connect(
        memory.clone(),
        UsageStore::with_path(dir.path().join("broker.json")).unwrap(),
        group,
        "broker",
        "",
        LeaseOptions {
            ttl,
            report_every: ttl / 10,
            ..options()
        },
        None,
        breaker.clone(),
    )
    .await
    .unwrap();
    let budget = Budget {
        max_tokens: Some(10_000),
        ..Budget::default()
    };
    leased.register(AGENT, Some(&budget)).await.unwrap();
    leased.start();
    (leased, breaker)
}

#[tokio::test]
async fn an_outage_of_the_store_and_its_end_are_each_logged_once() {
    let (logs, _capturing) = common::logs::capture();
    let memory = Arc::new(MemoryBackend::default());
    let group = format!("logs-{}", uuid::Uuid::new_v4().simple());
    let (leased, _) = logging_broker(&memory, &group).await;
    let admits = |admitted: bool| {
        let leased = &leased;
        async move || {
            let reserved = leased.try_reserve_egress(AGENT, None, 1, 0.0).unwrap();
            matches!(reserved, Reserve::Admitted(_)) == admitted
        }
    };
    memory.set_unreachable(true);
    wait_for("the lease expired", Duration::from_secs(5), admits(false)).await;
    memory.set_unreachable(false);
    wait_for("the lease renewed", Duration::from_secs(5), admits(true)).await;
    assert_eq!(logs.lines_with("Budget store unreachable").len(), 1);
    assert_eq!(logs.lines_with("Budget store reachable again").len(), 1);
    leased.shutdown().await;
}

#[tokio::test]
async fn a_trip_and_a_reset_from_the_group_are_logged_when_the_broker_takes_them() {
    let (logs, _capturing) = common::logs::capture();
    let memory = Arc::new(MemoryBackend::default());
    let group = format!("logs-{}", uuid::Uuid::new_v4().simple());
    let (leased, breaker) = logging_broker(&memory, &group).await;
    for (tripped, line) in [
        (true, "Fleet circuit breaker TRIPPED"),
        (false, "Fleet circuit breaker reset"),
    ] {
        memory.fleet(&group, Some(tripped)).await.unwrap();
        wait_for(line, Duration::from_secs(5), async || {
            breaker.load(Ordering::SeqCst) == tripped
        })
        .await;
        assert_eq!(logs.lines_with(line).len(), 1, "{}", logs.text());
    }
    leased.shutdown().await;
}

fn case() -> impl Strategy<Value = Case> {
    (
        2usize..=4,
        1u32..=4,
        100_000u64..300_000,
        0u64..=100,
        any::<bool>(),
        any::<u64>(),
    )
        .prop_map(|(brokers, cap, budget, overrun_pct, crash, seed)| Case {
            brokers,
            cap,
            budget,
            overrun_pct,
            crash,
            seed,
        })
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn brokers_sharing_an_in_process_store_stay_within_the_bound(case in case()) {
        runtime().block_on(async {
            let memory = Arc::new(MemoryBackend::default());
            run_case(case, memory.clone(), &*memory).await;
        });
    }

    #[test]
    fn brokers_sharing_an_in_process_store_stay_within_the_cost_ceiling_bound(case in ceiling_case()) {
        runtime().block_on(run_ceiling_case(case, Arc::new(MemoryBackend::default())));
    }
}

#[cfg(feature = "budget-redis")]
proptest! {
    #![proptest_config(ProptestConfig { cases: 3, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn brokers_sharing_redis_stay_within_the_bound(case in case()) {
        let Ok(url) = std::env::var("QONTAIN_TEST_REDIS_URL") else {
            eprintln!("QONTAIN_TEST_REDIS_URL unset; skipping");
            return Ok(());
        };
        runtime().block_on(async {
            let target: SocketAddr = tokio::net::lookup_host(
                url.trim_start_matches("redis://").split('/').next().unwrap(),
            )
            .await
            .unwrap()
            .next()
            .unwrap();
            let relay = Relay::start(target).await;
            let backend = qontain::state::budget_store::RedisBackend::new(
                &format!("redis://{}", relay.addr),
                None,
                None,
            )
            .unwrap();
            run_case(case, Arc::new(backend), &relay).await;
        });
    }

    #[test]
    fn brokers_sharing_redis_stay_within_the_cost_ceiling_bound(case in ceiling_case()) {
        let Ok(url) = std::env::var("QONTAIN_TEST_REDIS_URL") else {
            eprintln!("QONTAIN_TEST_REDIS_URL unset; skipping");
            return Ok(());
        };
        runtime().block_on(async {
            let backend = qontain::state::budget_store::RedisBackend::new(&url, None, None).unwrap();
            run_ceiling_case(case, Arc::new(backend)).await;
        });
    }
}
