# Broker load and soak tests

`broker-load.sh` measures what the egress broker costs and whether that
changed. It needs no root and no network: it builds
[`examples/broker_load.rs`](../../examples/broker_load.rs), which starts a
fake LLM provider and a broker as two child processes, and drives N agents
(each from its own loopback address, 127.0.0.2, .3, ...) with M concurrent
requests each, first straight at the provider and then through the broker.

```bash
scripts/load/broker-load.sh                       # ~80 s, compares with baseline.json
scripts/load/broker-load.sh --agents 8 --concurrency 1,8,64 --duration 30s
scripts/load/broker-load.sh --soak --duration 6h  # also fails on RSS or fd growth
scripts/load/broker-load.sh --record-baseline     # rewrite baseline.json from this host
```

Every option of the harness passes through; see
`cargo run --release --example broker_load -- run --help`. The fake
provider answers `POST /v1/messages` like Anthropic: JSON with
`--response-bytes` of text, or (`"stream": true`) an SSE stream of
`--sse-events` events of `--event-bytes`, `--sse-interval-ms` apart, after
`--latency-ms` (defaults: 5 ms, 2 KiB of JSON text, 100 events of 48 bytes
1 ms apart). `--mode json,sse` runs each kind as its own set of levels, and
within a level one-second rounds alternate between direct and broker, so a
change in the host's load affects both alike.
The broker sees `api.anthropic.com`, so every request goes through endpoint
classification, budget admission (each agent has a large token and cost
budget and `max_concurrent_requests` at the highest level) and metering.
`--flight-recorder` also records every request to disk.

## The report

JSON on stdout (and in `--out`). Per level (agents x concurrency x mode):

- `direct` and `broker`: requests, throughput, latency p50/p95/p99/max
  (to the last body byte), errors by status (`429`, `502`, ...) or by kind
  (`connect_error`, `body_error`).
- `added_latency_ms`: broker minus direct, per percentile. Latencies are
  kept in log-linear buckets with under 2% error, so differences smaller
  than that of the total latency are noise and can come out negative.
- `broker_cpu_percent` (of one core), `broker_rss_kb` and `broker_fds`
  (start, max, end of the broker phase; `broker_peak_rss_kb` and
  `broker_peak_fds` are over the whole run), from `/proc/<pid>/stat`,
  `/proc/<pid>/status` and `/proc/<pid>/fd`.

`samples` has RSS, fd count and CPU ticks over the whole run. With
`--soak`, one level runs for `--duration` after a short direct phase, and
`soak` holds the least-squares slope of RSS and fd count over time after a
warm-up (the first tenth of the run); the run fails if either is above
`--max-rss-growth-kb-per-hour` (default 4096) or `--max-fd-growth-per-hour`
(default 20). The defaults suit runs of hours; a run of minutes still
includes the allocator settling (a 4-minute run here rose by about 2 MB
after its first minute), so give short runs a looser limit, as the nightly
10-minute soak does with 32768. Think of the limit in bytes per request: at
130 requests a second, 100 bytes leaked per request is about 45 MB an hour.

## Baseline and compare

`broker_load compare --baseline A --report B` matches levels by agents,
concurrency and mode and fails when a level's added p99 latency, or the
broker's peak RSS over the whole run, is more than `--threshold` (default
25%) above the baseline. Peak RSS is compared per run rather than per level
because the allocator keeps what earlier levels grew it to. Small absolute
changes never fail (`--latency-floor-ms`, default 5; `--rss-floor-kb`,
default 8192): a few milliseconds of p99 is noise on a shared host.

**`baseline.json` is host-specific.** It was recorded on the host named in
its `host` field; numbers from another CPU, kernel or a busy machine are not
comparable. When the report's host differs from the baseline's, compare
prints the regressions as a warning and passes (`--any-host` makes them
fail). To gate on a real host, record a baseline there with
`--record-baseline` (on an otherwise idle machine) and compare against it.
The nightly workflow compares each run with the previous night's report from
the same runner image, and with the committed baseline only as a warning.

Worth knowing when reading the committed baseline: JSON requests through
the broker take about 40 ms longer than direct ones, the shape of Nagle's
algorithm meeting delayed ACKs on the agent-facing connection (the broker's
listener does not set `TCP_NODELAY`). And unpaced streams are expensive to
relay: `--mode sse --sse-events 500 --sse-interval-ms 0 --concurrency 16`
kept the broker at about nine cores on the recording host.

## On a real host

Run on an idle machine with at least as many cores as `agents x
concurrency / 4`; the provider, broker and load generator share the host.
Raise the open-file limit for large levels (`ulimit -n 65536`). For a soak,
run inside `tmux` or `nohup` and keep the report:

```bash
ulimit -n 65536
scripts/load/broker-load.sh --soak --duration 6h --out soak-$(date +%F).json
```

The harness measures the broker with plain-HTTP upstreams (the fake provider
has no TLS), so TLS to the provider is not part of the added latency.

## Sandbox churn soak (root)

[`scripts/soak-native.sh`](../soak-native.sh) starts and stops native-sandbox
agents repeatedly and checks that every cycle leaves nothing behind: veths,
iptables rules (filter and nat), cgroups under `/sys/fs/cgroup/qontain`,
locked uid leases and name locks under `/run/qontain`, staged layers and
views, agent records and agent processes. It needs root, iptables and a
Linux host:

```bash
cargo build --release
sudo scripts/soak-native.sh target/release/qontain 200 4   # 200 cycles x 4 agents
```
