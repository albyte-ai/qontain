//! Load and soak harness for the egress broker. See scripts/load/README.md.
//!
//! `broker_load run` starts a fake LLM provider and a broker in two child
//! processes of this binary, then drives N agents x M concurrent requests
//! at each concurrency level, first straight at the provider and then
//! through the broker, and prints a JSON report: the latency the broker
//! adds, throughput, errors by status, and the broker's RSS, open fds and
//! CPU over time. `--soak` also fails if RSS or fds grow over the run.
//! `broker_load compare` checks a report against a baseline.
//!
//! The broker is the library's broker with plain-HTTP upstreams (the fake
//! provider has no TLS), so TLS to the provider is not measured.

use clap::{Args, Parser, Subcommand, ValueEnum};
use futures_util::StreamExt;
use qontain::network::broker::{AgentPolicy, EgressBroker};
use qontain::state::events::EventLog;
use qontain::state::usage::UsageStore;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const PROVIDER_HOST: &str = "api.anthropic.com";
/// Length of one direct or broker round within a level.
const ROUND: Duration = Duration::from_secs(1);

#[derive(Parser)]
#[command(about = "Load and soak harness for the qontain egress broker")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Drive load and print a JSON report
    Run(RunArgs),
    /// Compare a report with a baseline; exit 1 on a regression
    Compare(CompareArgs),
    /// Internal: the fake provider
    #[command(hide = true)]
    Provider(ProviderArgs),
    /// Internal: the broker
    #[command(hide = true)]
    Broker(BrokerArgs),
}

#[derive(Args, Clone)]
struct ProviderArgs {
    /// Delay before the first response byte
    #[arg(long, default_value_t = 5)]
    latency_ms: u64,
    /// Text in a JSON response
    #[arg(long, default_value_t = 2048)]
    response_bytes: usize,
    /// Content events in a streamed response
    #[arg(long, default_value_t = 100)]
    sse_events: usize,
    /// Text per streamed event
    #[arg(long, default_value_t = 48)]
    event_bytes: usize,
    /// Pause between streamed events (timers make 1 ms nearer 2)
    #[arg(long, default_value_t = 1)]
    sse_interval_ms: u64,
}

#[derive(Args)]
struct BrokerArgs {
    #[arg(long)]
    provider: SocketAddr,
    #[arg(long)]
    agents: usize,
    /// budget.max_concurrent_requests per agent
    #[arg(long)]
    cap: u32,
    /// Attach a flight recorder (writes every request to disk)
    #[arg(long)]
    flight_recorder: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Mode {
    Json,
    Sse,
    Mixed,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Mode::Json => "json",
            Mode::Sse => "sse",
            Mode::Mixed => "mixed",
        }
    }
}

#[derive(Args)]
struct RunArgs {
    /// Agents, each with its own source address (127.0.0.2, .3, ...)
    #[arg(long, default_value_t = 4)]
    agents: usize,
    /// Concurrent requests per agent, one level per value
    #[arg(long, value_delimiter = ',', default_value = "1,4,16")]
    concurrency: Vec<usize>,
    /// Time per phase (direct and broker, at each level): 30s, 10m, 6h
    #[arg(long, default_value = "10s", value_parser = parse_duration)]
    duration: Duration,
    /// Response kinds, one set of levels per value
    #[arg(long, value_enum, value_delimiter = ',', default_value = "json,sse")]
    mode: Vec<Mode>,
    /// Request body size
    #[arg(long, default_value_t = 1024)]
    request_bytes: usize,
    /// Broker resource sampling interval (default: duration/500, at least 1s)
    #[arg(long, value_parser = parse_duration)]
    sample_interval: Option<Duration>,
    /// Soak: one level, broker phase only after a short direct phase, and
    /// fail if RSS or fd count trend upward
    #[arg(long)]
    soak: bool,
    /// Soak limit on RSS growth (least-squares slope after warm-up)
    #[arg(long, default_value_t = 4096.0)]
    max_rss_growth_kb_per_hour: f64,
    /// Soak limit on open-fd growth
    #[arg(long, default_value_t = 20.0)]
    max_fd_growth_per_hour: f64,
    /// Attach a flight recorder to the broker
    #[arg(long)]
    flight_recorder: bool,
    /// Write the report here as well as to stdout
    #[arg(long)]
    out: Option<std::path::PathBuf>,
    /// Free text stored in the report (e.g. what a baseline is for)
    #[arg(long)]
    note: Option<String>,
    #[command(flatten)]
    provider: ProviderArgs,
}

#[derive(Args)]
struct CompareArgs {
    #[arg(long)]
    baseline: std::path::PathBuf,
    #[arg(long)]
    report: std::path::PathBuf,
    /// Allowed relative regression
    #[arg(long, default_value_t = 0.25)]
    threshold: f64,
    /// Added p99 latency below this many ms over the baseline never fails
    #[arg(long, default_value_t = 5.0)]
    latency_floor_ms: f64,
    /// RSS growth below this many kB over the baseline never fails
    #[arg(long, default_value_t = 8192.0)]
    rss_floor_kb: f64,
    /// Fail on regressions even when the baseline came from another host
    #[arg(long)]
    any_host: bool,
}

fn parse_duration(s: &str) -> Result<Duration, String> {
    let (n, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = n.parse().map_err(|_| format!("bad duration {s:?}"))?;
    let secs = match unit {
        "" | "s" => n,
        "m" => n * 60,
        "h" => n * 3600,
        "ms" => return Ok(Duration::from_millis(n)),
        _ => return Err(format!("bad duration unit in {s:?}; use ms, s, m or h")),
    };
    Ok(Duration::from_secs(secs))
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let rt = tokio::runtime::Runtime::new()?;
    match cli.command {
        Cmd::Provider(args) => rt.block_on(provider(args)),
        Cmd::Broker(args) => rt.block_on(broker(args)),
        Cmd::Run(args) => rt.block_on(run(args)),
        Cmd::Compare(args) => compare(args),
    }
}

/// Exit when the parent closes our stdin, so children never outlive it.
fn exit_with_parent() {
    std::thread::spawn(|| {
        let mut sink = String::new();
        while std::io::stdin().read_line(&mut sink).is_ok_and(|n| n > 0) {}
        std::process::exit(0);
    });
}

fn announce(addr: SocketAddr) {
    println!("listening {addr}");
    std::io::stdout().flush().unwrap();
}

async fn provider(args: ProviderArgs) -> anyhow::Result<()> {
    exit_with_parent();
    let args = Arc::new(args);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    announce(listener.local_addr()?);
    let app = axum::Router::new().route(
        "/v1/messages",
        axum::routing::post(move |body: axum::body::Bytes| {
            let args = args.clone();
            async move { respond(&args, &body).await }
        }),
    );
    axum::serve(listener, app).await?;
    Ok(())
}

async fn respond(args: &ProviderArgs, body: &[u8]) -> axum::response::Response {
    let request: Value = serde_json::from_slice(body).unwrap_or_default();
    let output = request["max_tokens"].as_u64().unwrap_or(256);
    let input = body.len() as u64 / 4;
    tokio::time::sleep(Duration::from_millis(args.latency_ms)).await;
    let builder = axum::response::Response::builder();
    if !request["stream"].as_bool().unwrap_or(false) {
        let message = json!({
            "id": "msg_load", "type": "message", "role": "assistant",
            "model": "claude-sonnet-4-5",
            "content": [{"type": "text", "text": "x".repeat(args.response_bytes)}],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": input, "output_tokens": output},
        });
        return builder
            .header("content-type", "application/json")
            .body(axum::body::Body::from(message.to_string()))
            .unwrap();
    }
    let start = format!(
        "event: message_start\ndata: {}\n\n",
        json!({"type": "message_start", "message": {"id": "msg_load", "model": "claude-sonnet-4-5",
            "usage": {"input_tokens": input, "output_tokens": 1}}})
    );
    let delta = format!(
        "event: content_block_delta\ndata: {}\n\n",
        json!({"type": "content_block_delta", "index": 0,
            "delta": {"type": "text_delta", "text": "x".repeat(args.event_bytes)}})
    );
    let end = format!(
        "event: message_delta\ndata: {}\n\nevent: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n",
        json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": output}})
    );
    let (events, interval) = (args.sse_events, Duration::from_millis(args.sse_interval_ms));
    let stream = futures_util::stream::unfold(0usize, move |i| {
        let (start, delta, end) = (start.clone(), delta.clone(), end.clone());
        async move {
            let chunk = match i {
                0 => start,
                i if i <= events => {
                    if !interval.is_zero() {
                        tokio::time::sleep(interval).await;
                    }
                    delta
                }
                i if i == events + 1 => end,
                _ => return None,
            };
            Some((Ok::<_, std::io::Error>(chunk), i + 1))
        }
    });
    builder
        .header("content-type", "text/event-stream")
        .body(axum::body::Body::from_stream(stream))
        .unwrap()
}

fn agent_ip(i: usize) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(
        127,
        0,
        (2 + i / 250) as u8,
        (2 + i % 250) as u8,
    ))
}

async fn broker(args: BrokerArgs) -> anyhow::Result<()> {
    exit_with_parent();
    let dir = tempfile::tempdir()?;
    let broker =
        EgressBroker::new_insecure_for_tests(UsageStore::with_path(dir.path().join("usage.json"))?)
            .with_test_resolution(PROVIDER_HOST, args.provider);
    if args.flight_recorder {
        let log = EventLog::create_at("load", dir.path().join("events.jsonl"))?;
        broker.attach_event_log(Arc::new(log)).await;
    }
    for i in 0..args.agents {
        let budget = serde_json::from_value(json!({
            "max_tokens": 1u64 << 60,
            "max_cost_usd": 1e12,
            "max_concurrent_requests": args.cap,
        }))?;
        broker
            .try_register(AgentPolicy {
                agent_name: format!("load-{i}"),
                source_ips: vec![agent_ip(i).to_string()],
                allowed_hosts: vec![format!("{PROVIDER_HOST}:{}", args.provider.port())],
                budget: Some(budget),
                ..Default::default()
            })
            .await?;
    }
    let (addr, bound) = broker.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    announce(addr);
    bound.serve().await
}

/// A child of this binary that prints its address first.
struct Spawned {
    child: Child,
    addr: SocketAddr,
}

impl Drop for Spawned {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn(args: &[String]) -> anyhow::Result<Spawned> {
    let mut child = Command::new(std::env::current_exe()?)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let mut line = String::new();
    std::io::BufReader::new(child.stdout.take().unwrap()).read_line(&mut line)?;
    let addr = line
        .trim()
        .strip_prefix("listening ")
        .ok_or_else(|| anyhow::anyhow!("child {args:?} did not start: {line:?}"))?
        .parse()?;
    Ok(Spawned { child, addr })
}

/// Latencies in microseconds, in log-linear buckets (under 2% error).
#[derive(Clone)]
struct Histogram {
    counts: Vec<u64>,
    total: u64,
    max: u64,
}

const SUB: u64 = 64;

impl Histogram {
    fn new() -> Self {
        Self {
            counts: vec![0; 64 * SUB as usize],
            total: 0,
            max: 0,
        }
    }

    fn index(v: u64) -> usize {
        if v < 2 * SUB {
            return v as usize;
        }
        let shift = 63 - v.leading_zeros() as u64 - SUB.trailing_zeros() as u64;
        ((shift + 1) * SUB + (v >> shift) - SUB) as usize
    }

    fn value(i: usize) -> u64 {
        let i = i as u64;
        if i < 2 * SUB {
            return i;
        }
        let shift = i / SUB - 1;
        (i % SUB + SUB) << shift
    }

    fn record(&mut self, d: Duration) {
        let us = d.as_micros() as u64;
        self.counts[Self::index(us)] += 1;
        self.total += 1;
        self.max = self.max.max(us);
    }

    fn merge(&mut self, other: &Histogram) {
        for (a, b) in self.counts.iter_mut().zip(&other.counts) {
            *a += b;
        }
        self.total += other.total;
        self.max = self.max.max(other.max);
    }

    fn percentile_ms(&self, p: f64) -> f64 {
        if self.total == 0 {
            return 0.0;
        }
        let rank = ((p / 100.0) * self.total as f64).ceil().max(1.0) as u64;
        let mut seen = 0;
        for (i, c) in self.counts.iter().enumerate() {
            seen += c;
            if seen >= rank {
                let (lo, hi) = (Self::value(i), Self::value(i + 1));
                return (lo + hi) as f64 / 2.0 / 1000.0;
            }
        }
        self.max as f64 / 1000.0
    }
}

#[derive(Clone)]
struct PhaseResult {
    latency: Histogram,
    errors: BTreeMap<String, u64>,
    ok: u64,
    elapsed: Duration,
}

impl Default for PhaseResult {
    fn default() -> Self {
        Self {
            latency: Histogram::new(),
            errors: BTreeMap::new(),
            ok: 0,
            elapsed: Duration::ZERO,
        }
    }
}

impl PhaseResult {
    fn merge(&mut self, other: PhaseResult) {
        self.latency.merge(&other.latency);
        for (k, v) in other.errors {
            *self.errors.entry(k).or_default() += v;
        }
        self.ok += other.ok;
        self.elapsed += other.elapsed;
    }

    fn to_json(&self) -> Value {
        let requests = self.ok + self.errors.values().sum::<u64>();
        json!({
            "requests": requests,
            "ok": self.ok,
            "throughput_rps": round(self.ok as f64 / self.elapsed.as_secs_f64()),
            "latency_ms": {
                "p50": round(self.latency.percentile_ms(50.0)),
                "p95": round(self.latency.percentile_ms(95.0)),
                "p99": round(self.latency.percentile_ms(99.0)),
                "max": round(self.latency.max as f64 / 1000.0),
            },
            "errors": self.errors,
        })
    }
}

fn round(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn request_body(bytes: usize, stream: bool) -> String {
    json!({
        "model": "claude-sonnet-4-5",
        "max_tokens": 256,
        "stream": stream,
        "messages": [{"role": "user", "content": "x".repeat(bytes)}],
    })
    .to_string()
}

async fn drive(
    url: &str,
    agents: usize,
    concurrency: usize,
    duration: Duration,
    mode: Mode,
    request_bytes: usize,
) -> PhaseResult {
    let bodies = Arc::new([
        request_body(request_bytes, false),
        request_body(request_bytes, true),
    ]);
    let start = Instant::now();
    let deadline = start + duration;
    let mut tasks = Vec::new();
    for agent in 0..agents {
        let client = reqwest::Client::builder()
            .local_address(agent_ip(agent))
            .pool_max_idle_per_host(concurrency)
            .build()
            .unwrap();
        for worker in 0..concurrency {
            let (client, url, bodies) = (client.clone(), url.to_string(), bodies.clone());
            tasks.push(tokio::spawn(async move {
                let mut latency = Histogram::new();
                let mut errors: BTreeMap<String, u64> = BTreeMap::new();
                let mut ok = 0;
                let mut n = worker;
                while Instant::now() < deadline {
                    let stream = match mode {
                        Mode::Json => false,
                        Mode::Sse => true,
                        Mode::Mixed => n % 2 == 1,
                    };
                    n += 1;
                    let sent = Instant::now();
                    let outcome = match client
                        .post(&url)
                        .header("content-type", "application/json")
                        .body(bodies[usize::from(stream)].clone())
                        .send()
                        .await
                    {
                        Ok(response) => {
                            let status = response.status().as_u16();
                            let mut body = response.bytes_stream();
                            let mut failed = false;
                            while let Some(chunk) = body.next().await {
                                failed |= chunk.is_err();
                            }
                            match (status, failed) {
                                (200, false) => Ok(()),
                                (200, true) => Err("body_error".to_string()),
                                (status, _) => Err(status.to_string()),
                            }
                        }
                        Err(e) if e.is_connect() => Err("connect_error".to_string()),
                        Err(_) => Err("request_error".to_string()),
                    };
                    match outcome {
                        Ok(()) => {
                            latency.record(sent.elapsed());
                            ok += 1;
                        }
                        Err(kind) => *errors.entry(kind).or_default() += 1,
                    }
                }
                (latency, errors, ok)
            }));
        }
    }
    let mut result = PhaseResult::default();
    for task in tasks {
        let (latency, errors, ok) = task.await.unwrap();
        result.merge(PhaseResult {
            latency,
            errors,
            ok,
            elapsed: Duration::ZERO,
        });
    }
    result.elapsed = start.elapsed();
    result
}

#[derive(Clone, Copy, Default)]
struct Sample {
    t_s: f64,
    rss_kb: u64,
    fds: u64,
    cpu_ticks: u64,
}

fn sample(pid: u32, since: Instant) -> Option<Sample> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let rss_kb = status
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))?
        .trim()
        .trim_end_matches("kB")
        .trim()
        .parse()
        .ok()?;
    let fds = std::fs::read_dir(format!("/proc/{pid}/fd")).ok()?.count() as u64;
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Fields after the parenthesised command name: utime is 14th, stime 15th.
    let fields: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    let cpu_ticks = fields.get(11)?.parse::<u64>().ok()? + fields.get(12)?.parse::<u64>().ok()?;
    Some(Sample {
        t_s: since.elapsed().as_secs_f64(),
        rss_kb,
        fds,
        cpu_ticks,
    })
}

fn clock_ticks() -> f64 {
    // SAFETY: sysconf has no preconditions.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks > 0 { ticks as f64 } else { 100.0 }
}

/// Least-squares slope of `y` over `t` (per hour).
fn slope_per_hour(points: &[(f64, f64)]) -> f64 {
    let n = points.len() as f64;
    if n < 2.0 {
        return 0.0;
    }
    let (mt, my) = points
        .iter()
        .fold((0.0, 0.0), |(a, b), (t, y)| (a + t / n, b + y / n));
    let (num, den) = points.iter().fold((0.0, 0.0), |(num, den), (t, y)| {
        (num + (t - mt) * (y - my), den + (t - mt) * (t - mt))
    });
    if den == 0.0 { 0.0 } else { num / den * 3600.0 }
}

fn host_info() -> Value {
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let model = cpuinfo
        .lines()
        .find_map(|l| l.strip_prefix("model name"))
        .and_then(|l| l.split_once(':'))
        .map(|(_, m)| m.trim().to_string())
        .unwrap_or_default();
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    json!({
        "cpus": std::thread::available_parallelism().map_or(0, |n| n.get()),
        "cpu_model": model,
        "kernel": kernel.trim(),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
    })
}

async fn run(args: RunArgs) -> anyhow::Result<()> {
    let p = &args.provider;
    let provider = spawn(&[
        "provider".into(),
        format!("--latency-ms={}", p.latency_ms),
        format!("--response-bytes={}", p.response_bytes),
        format!("--sse-events={}", p.sse_events),
        format!("--event-bytes={}", p.event_bytes),
        format!("--sse-interval-ms={}", p.sse_interval_ms),
    ])?;
    let levels: Vec<(Mode, usize)> = if args.soak {
        vec![(args.mode[0], args.concurrency[0])]
    } else {
        args.mode
            .iter()
            .flat_map(|m| args.concurrency.iter().map(|c| (*m, *c)))
            .collect()
    };
    let cap = levels.iter().map(|(_, c)| *c).max().unwrap_or(1);
    let mut broker_args = vec![
        "broker".into(),
        format!("--provider={}", provider.addr),
        format!("--agents={}", args.agents),
        format!("--cap={cap}"),
    ];
    if args.flight_recorder {
        broker_args.push("--flight-recorder".into());
    }
    let broker = spawn(&broker_args)?;
    let broker_pid = broker.child.id();
    let direct_url: &'static str = format!("http://{}/v1/messages", provider.addr).leak();
    let broker_url: &'static str = format!(
        "http://{}/egress/{PROVIDER_HOST}:{}/v1/messages",
        broker.addr,
        provider.addr.port()
    )
    .leak();

    let began = Instant::now();
    let interval = args.sample_interval.unwrap_or_else(|| {
        (args.duration * levels.len() as u32 * 2 / 500).max(Duration::from_secs(1))
    });
    let samples = Arc::new(std::sync::Mutex::new(Vec::<Sample>::new()));
    let sampler = {
        let samples = samples.clone();
        tokio::spawn(async move {
            loop {
                if let Some(s) = sample(broker_pid, began) {
                    samples.lock().unwrap().push(s);
                }
                tokio::time::sleep(interval).await;
            }
        })
    };
    let ticks = clock_ticks();
    let mut level_reports = Vec::new();
    // Warm up connections and the broker's allocator before measuring.
    drive(
        broker_url,
        args.agents,
        1,
        Duration::from_secs(1),
        Mode::Mixed,
        args.request_bytes,
    )
    .await;
    let mut load_start = None;
    for &(mode, concurrency) in &levels {
        eprintln!(
            "level: {} agents x {concurrency} concurrent, {}, {:?} each direct and via the broker",
            args.agents,
            mode.name(),
            args.duration
        );
        let drive_for = |url: &'static str, time: Duration| {
            drive(
                url,
                args.agents,
                concurrency,
                time,
                mode,
                args.request_bytes,
            )
        };
        let mut direct = PhaseResult::default();
        let mut via = PhaseResult::default();
        let mut broker_ticks = 0;
        let mut broker_secs = 0.0;
        let before = sample(broker_pid, began).unwrap_or_default();
        // Direct and broker rounds alternate, so a change in the host's
        // load hits both alike. A soak runs the broker for the whole time.
        let rounds: Vec<(Duration, Duration)> = if args.soak {
            vec![(args.duration.min(Duration::from_secs(30)), args.duration)]
        } else {
            let n = (args.duration.as_secs_f64() / ROUND.as_secs_f64())
                .ceil()
                .max(1.0) as u32;
            vec![(args.duration / n, args.duration / n); n as usize]
        };
        for (direct_time, broker_time) in rounds {
            direct.merge(drive_for(direct_url, direct_time).await);
            let start = sample(broker_pid, began).unwrap_or_default();
            load_start.get_or_insert(start.t_s);
            via.merge(drive_for(broker_url, broker_time).await);
            let end = sample(broker_pid, began).unwrap_or_default();
            broker_ticks += end.cpu_ticks.saturating_sub(start.cpu_ticks);
            broker_secs += end.t_s - start.t_s;
        }
        let after = sample(broker_pid, began).unwrap_or_default();
        let phase: Vec<Sample> = samples
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.t_s >= before.t_s && s.t_s <= after.t_s)
            .copied()
            .collect();
        let rss_max = phase
            .iter()
            .map(|s| s.rss_kb)
            .chain([after.rss_kb])
            .max()
            .unwrap_or(0);
        let fds_max = phase
            .iter()
            .map(|s| s.fds)
            .chain([after.fds])
            .max()
            .unwrap_or(0);
        let cpu = broker_ticks as f64 / ticks / broker_secs.max(1e-9) * 100.0;
        let added = |p: f64| round(via.latency.percentile_ms(p) - direct.latency.percentile_ms(p));
        eprintln!(
            "  added latency p50/p95/p99 {:.3}/{:.3}/{:.3} ms, {:.0} req/s via the broker ({:.0} direct), errors {:?}, broker {:.0}% CPU, RSS {} kB, {} fds",
            added(50.0),
            added(95.0),
            added(99.0),
            via.ok as f64 / via.elapsed.as_secs_f64(),
            direct.ok as f64 / direct.elapsed.as_secs_f64(),
            via.errors,
            cpu,
            rss_max,
            fds_max
        );
        level_reports.push(json!({
            "agents": args.agents,
            "concurrency_per_agent": concurrency,
            "total_concurrency": args.agents * concurrency,
            "mode": mode.name(),
            "direct": direct.to_json(),
            "broker": via.to_json(),
            "added_latency_ms": {"p50": added(50.0), "p95": added(95.0), "p99": added(99.0)},
            "broker_cpu_percent": round(cpu),
            "broker_rss_kb": {"start": before.rss_kb, "max": rss_max, "end": after.rss_kb},
            "broker_fds": {"start": before.fds, "max": fds_max, "end": after.fds},
        }));
    }
    sampler.abort();
    let samples = samples.lock().unwrap().clone();

    let mut failed = Vec::new();
    let soak = if args.soak {
        // Skip warm-up: the first tenth of the broker phase, and at least
        // 15 minutes or half the phase, whichever is less. RSS can take
        // over ten minutes to level off under steady load.
        let from = load_start.unwrap_or(0.0);
        let length = samples.last().map_or(0.0, |s| s.t_s) - from;
        let warm = from + (length / 10.0).max(900.0f64.min(length / 2.0));
        let steady: Vec<&Sample> = samples.iter().filter(|s| s.t_s >= warm).collect();
        let rss = slope_per_hour(
            &steady
                .iter()
                .map(|s| (s.t_s, s.rss_kb as f64))
                .collect::<Vec<_>>(),
        );
        let fds = slope_per_hour(
            &steady
                .iter()
                .map(|s| (s.t_s, s.fds as f64))
                .collect::<Vec<_>>(),
        );
        if rss > args.max_rss_growth_kb_per_hour {
            failed.push(format!(
                "RSS grows {rss:.0} kB/h > {}",
                args.max_rss_growth_kb_per_hour
            ));
        }
        if fds > args.max_fd_growth_per_hour {
            failed.push(format!(
                "open fds grow {fds:.1}/h > {}",
                args.max_fd_growth_per_hour
            ));
        }
        json!({
            "steady_from_s": round(warm),
            "samples": steady.len(),
            "rss_slope_kb_per_hour": round(rss),
            "fd_slope_per_hour": round(fds),
            "max_rss_growth_kb_per_hour": args.max_rss_growth_kb_per_hour,
            "max_fd_growth_per_hour": args.max_fd_growth_per_hour,
            "pass": failed.is_empty(),
        })
    } else {
        Value::Null
    };

    let report = json!({
        "tool": "qontain-broker-load",
        "format": 1,
        "note": args.note,
        "host": host_info(),
        "config": {
            "agents": args.agents,
            "concurrency": args.concurrency,
            "duration_s": args.duration.as_secs_f64(),
            "mode": args.mode.iter().map(|m| m.name()).collect::<Vec<_>>(),
            "request_bytes": args.request_bytes,
            "provider": {
                "latency_ms": p.latency_ms,
                "response_bytes": p.response_bytes,
                "sse_events": p.sse_events,
                "event_bytes": p.event_bytes,
                "sse_interval_ms": p.sse_interval_ms,
            },
            "flight_recorder": args.flight_recorder,
            "soak": args.soak,
        },
        "levels": level_reports,
        "broker_peak_rss_kb": samples.iter().map(|s| s.rss_kb).max().unwrap_or(0),
        "broker_peak_fds": samples.iter().map(|s| s.fds).max().unwrap_or(0),
        "soak": soak,
        "samples": samples.iter().map(|s| json!({
            "t_s": round(s.t_s), "rss_kb": s.rss_kb, "fds": s.fds, "cpu_ticks": s.cpu_ticks,
        })).collect::<Vec<_>>(),
    });
    let text = serde_json::to_string_pretty(&report)?;
    println!("{text}");
    if let Some(out) = &args.out {
        std::fs::write(out, format!("{text}\n"))?;
    }
    drop(broker);
    drop(provider);
    if !failed.is_empty() {
        anyhow::bail!("soak failed: {}", failed.join("; "));
    }
    Ok(())
}

fn compare(args: CompareArgs) -> anyhow::Result<()> {
    let read = |p: &std::path::Path| -> anyhow::Result<Value> {
        Ok(serde_json::from_slice(&std::fs::read(p)?)?)
    };
    let (baseline, report) = (read(&args.baseline)?, read(&args.report)?);
    let host = |v: &Value| (v["host"]["cpu_model"].clone(), v["host"]["cpus"].clone());
    let same_host = host(&baseline) == host(&report);
    let key = |l: &Value| {
        (
            l["agents"].as_u64(),
            l["concurrency_per_agent"].as_u64(),
            l["mode"].as_str().map(str::to_string),
        )
    };
    let mut regressions = Vec::new();
    for level in report["levels"].as_array().into_iter().flatten() {
        let Some(base) = baseline["levels"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|b| key(b) == key(level))
        else {
            println!("no baseline for {:?}; skipped", key(level));
            continue;
        };
        let name = format!(
            "{} agents x {} {}",
            level["agents"], level["concurrency_per_agent"], level["mode"]
        );
        let p99 = level["added_latency_ms"]["p99"].as_f64().unwrap_or(0.0);
        // Noise can make a small added latency negative; it is no lower than 0.
        let base_p99 = base["added_latency_ms"]["p99"]
            .as_f64()
            .unwrap_or(0.0)
            .max(0.0);
        let p99_limit = (base_p99 * (1.0 + args.threshold)).max(base_p99 + args.latency_floor_ms);
        let verdict = if p99 > p99_limit { "REGRESSED" } else { "ok" };
        println!(
            "{name}: added p99 {p99:.3} ms (baseline {base_p99:.3}, limit {p99_limit:.3}) {verdict}"
        );
        if p99 > p99_limit {
            regressions.push(format!(
                "{name}: added p99 latency {p99:.3} ms > {p99_limit:.3}"
            ));
        }
    }
    // Peak RSS over the whole run: per level it depends on the levels
    // before it, since the allocator keeps what it has grown to.
    let rss = report["broker_peak_rss_kb"].as_f64().unwrap_or(0.0);
    let base_rss = baseline["broker_peak_rss_kb"].as_f64().unwrap_or(0.0);
    let rss_limit = (base_rss * (1.0 + args.threshold)).max(base_rss + args.rss_floor_kb);
    let verdict = if rss > rss_limit { "REGRESSED" } else { "ok" };
    println!(
        "broker peak RSS {rss:.0} kB (baseline {base_rss:.0}, limit {rss_limit:.0}) {verdict}"
    );
    if rss > rss_limit {
        regressions.push(format!("broker peak RSS {rss:.0} kB > {rss_limit:.0}"));
    }
    if regressions.is_empty() {
        println!("no regression");
        return Ok(());
    }
    if !same_host && !args.any_host {
        println!(
            "warning: the baseline was recorded on another host ({:?} vs {:?}); not failing for: {}",
            host(&baseline),
            host(&report),
            regressions.join("; ")
        );
        return Ok(());
    }
    anyhow::bail!(
        "regression against {}: {}",
        args.baseline.display(),
        regressions.join("; ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_buckets_round_trip_within_two_percent() {
        for v in [0u64, 1, 127, 128, 129, 1000, 65_535, 1 << 30, u64::MAX >> 8] {
            let i = Histogram::index(v);
            assert!(
                Histogram::value(i) <= v && v < Histogram::value(i + 1),
                "{v}"
            );
            assert!(
                (v - Histogram::value(i)) as f64 <= v as f64 / 60.0 + 1.0,
                "{v}"
            );
        }
        let mut h = Histogram::new();
        for ms in 1..=100 {
            h.record(Duration::from_millis(ms));
        }
        assert!((h.percentile_ms(50.0) - 50.0).abs() < 1.0);
        assert!((h.percentile_ms(99.0) - 99.0).abs() < 2.0);
    }

    #[test]
    fn slope_and_durations() {
        let flat: Vec<(f64, f64)> = (0..100).map(|t| (t as f64, 5.0)).collect();
        assert_eq!(slope_per_hour(&flat), 0.0);
        let rising: Vec<(f64, f64)> = (0..100).map(|t| (t as f64, t as f64)).collect();
        assert!((slope_per_hour(&rising) - 3600.0).abs() < 1e-6);
        assert_eq!(parse_duration("6h").unwrap(), Duration::from_secs(21600));
        assert_eq!(parse_duration("250ms").unwrap(), Duration::from_millis(250));
        assert!(parse_duration("5x").is_err());
    }
}
