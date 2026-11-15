# Budgets across several brokers

Status: rollout phases 1-3 are implemented (the `BudgetStore` trait, the
Redis backend behind `--features budget-redis`, and the fleet circuit
breaker); phase 4 (DynamoDB) is not. Configuration and failure semantics
are in [operations.md](../operations.md#shared-budgets-several-brokers);
[Implementation notes](#implementation-notes) lists where the
implementation differs from the proposal below.

## Problem

A budget is enforced by the broker that serves the agent, and every broker
enforces it alone. That is right when one broker serves an agent, which is
how `qontain run` and `qontain compose` work. It breaks when several brokers
serve the same agent identity:

- an ECS service or Kubernetes deployment with N tasks, each with a
  `qontain broker` sidecar, all running the same agent with the same
  budget;
- two brokers behind a load balancer for availability;
- a fleet of agents that should share one spend ceiling (the circuit
  breaker) across hosts.

With N brokers, each admits up to the full budget, so the agent can spend
N times what the operator wrote. The circuit breaker trips on one broker's
spend only.

### What exists today

- **Admission** (`src/state/usage.rs`): a request is admitted when recorded
  usage, live reservations and its own pessimistic estimate together stay
  within each ceiling. The estimate is reserved, then replaced by the
  metered usage when the response ends. An unrefreshed reservation expires
  after 10 minutes.
- **Ledger**: one in-memory ledger per usage file per process. Changes are
  kept as per-agent deltas and merged into `~/.qontain/usage.json` under
  `flock`, so processes on one host add up their recorded usage. The
  reservations stay local to each process.
- **Concurrency cap**: at most `budget.max_concurrent_requests` (default
  16) egress requests in flight per agent, per broker. That cap is what
  bounds overshoot today, because metering happens after a response.
- **Circuit breaker**: an `AtomicBool` per broker, tripped at an aggregate
  spend ceiling or through `POST /control/breaker`.

So on one host, the recorded totals already merge across processes. Across
hosts nothing is shared, and even on one host two brokers can each admit
against the same headroom before either records anything.

## Goals

1. One budget, enforced across every broker that serves the same agent
   identity, with a stated bound on overshoot.
2. No call to a shared service on every request. Admission stays a local,
   in-memory decision.
3. Fail closed. When the brokers cannot coordinate, an agent is not given
   more than its budget; it is refused after a bounded grace period.
4. The single-broker path does not change. It needs no new configuration
   and no new dependency.
5. One fleet-wide circuit breaker, which trips within seconds on every
   broker.

## Non-goals

- High availability of the broker itself. Schedulers already do that.
- Merging flight recorders across brokers. Events gain a broker id, and
  merging them is a separate piece of work.
- Exact accounting. Metering happens after the fact, as it does on one
  node today.
- Moving the `max_duration_secs` wall-clock limit out of the agent's own
  lifetime.

## Proposal: budget leases

Brokers that share a budget take **leases** on it from a shared store. A
lease is a slice of the remaining budget that one broker may spend without
asking again. Admission checks the broker's own leases, in memory, exactly
as it checks the whole budget today.

### Budget groups

A budget is shared by name. Brokers that use the same `group` share one
budget per agent name:

```yaml
# qontain broker --config
budget_store:
  url: redis://budgets.internal:6379/0   # or dynamodb://table-name
  group: research-prod                   # brokers sharing budgets
  password_file: /run/secrets/redis      # never inline
agents:
  researcher:
    budget: {max_cost_usd: 50, max_tokens: 2000000, max_tool_calls: 500}
```

Without `budget_store`, a broker behaves as it does today. The store's key
is `qontain/<group>/<agent>`, so groups cannot see one another's counters.

### The store

For each budget key the store holds:

| Field | Meaning |
|---|---|
| `limit` | The budget, written by the first broker to register it; others must match or refuse to start |
| `committed` | Metered usage reported by all brokers |
| `leased` | Sum of outstanding leases |
| `leases/<broker>` | Each broker's lease: amount, expiry |
| `run` | Run id: a new run (`compose up`) resets the counters |

Any store with an atomic conditional update works. The first two backends
would be Redis (a Lua script per operation) and DynamoDB (conditional
writes). Both sit behind a `BudgetStore` trait, which the single-node ledger
also implements.

### Taking and using a lease

1. When a broker registers an agent, it asks for a lease. The store grants
   `min(remaining / (2 × brokers), slice_max)` per ceiling, where
   `remaining = limit − committed − leased`. If that is less than one
   request's estimate, it grants what is left. The grant and the increment
   of `leased` happen in one atomic update.
2. Admission works exactly as today, except that the ceiling is the
   broker's lease rather than the whole budget. Requests are reserved and
   metered locally against the lease.
3. Every second, and whenever a lease is more than three-quarters used, the
   broker reports its metered usage. In one update, `committed` goes up by
   that usage, `leased` goes down by it, and the lease is renewed and
   topped up.
4. A request whose estimate does not fit in the lease waits for a top-up
   (with a timeout of about 250 ms) and is refused if none comes, with the
   same `429` the agent sees today when its budget is used up.
5. On a clean shutdown the broker returns what is left of its lease. A
   broker that dies loses its lease when it expires (30 seconds without
   renewal), and the unspent part goes back to `remaining`.

Leases are carved out of the remainder, so the leases together never exceed
the budget. That is what makes the bound below hold without a call per
request.

### The overshoot bound

Total spend can exceed the budget only by metering that arrives after
admission:

- the gap between a request's estimate and its metered usage, at most
  `max_concurrent_requests` requests per broker, as today;
- usage a broker metered but had not yet reported when it died (at most one
  reporting interval's worth). That usage was spent inside its lease, so it
  is lost from the accounting, not added on top of the budget.

So the bound across N brokers is N × today's single-broker bound. Operators
who need it tighter lower `max_concurrent_requests`.

### When the store is unreachable

A broker keeps admitting against the lease it holds until the lease
expires, then refuses egress for that agent with `503`
(`budget_store_unavailable`) and records `egress_denied`. It never falls
back to treating its local view as the whole budget. An operator can choose
that instead, per broker, with `on_store_loss: local`; the docs would state
plainly that this gives up the shared bound.

### Circuit breaker

The store also holds a fleet counter of committed spend and a `tripped`
flag:

- A broker that sees committed spend reach the fleet ceiling sets
  `tripped` in the same update that commits the spend.
- Brokers read the flag with every report (once a second) and trip
  locally. A local trip, such as through `POST /control/breaker`, also sets
  the shared flag.
- Resetting it still needs `QONTAIN_CONTROL_TOKEN`, and the reset clears
  the shared flag.

A trip therefore reaches every broker within about one reporting interval.

### Tool calls

`max_tool_calls` uses the same leases, with whole numbers. A tool call is
reserved before it is sent and committed when it returns, as today.

## Alternatives considered

| Approach | Why not |
|---|---|
| A store round trip on every request (conditional update of usage) | Exact, but every model call and tool call waits on the store, and the store's latency and availability become the broker's. |
| Gossip or CRDT counters between brokers | No dependency, but the bound depends on gossip delay and on brokers seeing each other, which a scheduler does not guarantee. Two partitioned brokers each spend the full budget. |
| A qontain coordinator process | Another service for operators to deploy and keep available, for what an existing store does well. It could be added later as one more `BudgetStore`. |
| Static split: each of N brokers gets 1/N | Simple, but strands budget on idle brokers and needs N in advance, which autoscaling changes. |

## Security

- The store holds counters and lease records, never prompts, responses or
  credentials. Its own credentials come from a file or the environment, like
  broker-held credentials, and are never written to events or logs.
- Brokers in one group trust each other. A compromised broker can take
  leases and spend the group's budget, or trip the breaker. That is no worse
  than a compromised single broker, but it applies across the group.
  Isolate tenants by giving them separate groups and store credentials,
  scoped to their key prefix where the store supports it (Redis ACL key
  patterns, DynamoDB leading-key conditions).
- The store must not be reachable from agents. In the sidecar layout, only
  the broker container has the store's network path and credentials.

## Testing

- `BudgetStore` contract tests run against the local ledger, Redis in a
  container and DynamoDB Local.
- A property test runs N brokers against one store, with random request
  sizes, metering errors, broker crashes and store outages. It checks that
  committed spend stays within the budget plus the stated bound, and that
  no agent is admitted while the store has been unreachable for longer than
  the lease TTL.
- An end-to-end script runs three `qontain broker` processes sharing a
  group and one fake provider, and drives them past the budget.

## Rollout

1. Refactor admission behind `BudgetStore`, with the current ledger as the
   only implementation. No change in behaviour; the existing tests and the
   coverage gate apply.
2. Add the Redis backend behind a `budget-redis` feature, with the property
   test and the three-broker end-to-end script.
3. Add the fleet circuit breaker.
4. Add the DynamoDB backend.

## Open questions

- Should a compose run (one host) also be able to join a group, so a laptop
  run and a CI run share one budget?
- What should the store hold for `qontain top` and the dashboard: committed
  usage only, or each broker's leases and their age?
- How should the lease split adapt to load, so that a busy broker is not
  starved by idle brokers holding leases? A first version could
  grant less to brokers that return most of their lease unspent.

## Implementation notes

What was built, and where it departs from the proposal above.

- **Two traits.** `BudgetStore` (`src/state/budget_store/`) is what
  admission calls: reserve, release, refresh and charge egress estimates,
  reserve and commit tool calls, wait for a top-up, and hear of breaker
  changes. The usage ledger (`UsageStore`) implements it exactly as
  admission worked before and is the default; `LeasedBudgets` implements it
  over leases. The store the proposal calls `BudgetStore` is
  `LeaseBackend`: register, report (commit, renew, top up or return), and
  the group's breaker. `MemoryBackend` (in-process, the reference) and
  `RedisBackend` implement it; a DynamoDB backend would be a third.
- **Grants.** A lease is topped up *to* a target, not *by* one each second
  (that would let an idle broker collect the whole remainder): the target
  is `min(limit / 10, (limit − committed − other leases) / (2 × brokers))`,
  `slice_max` being a tenth of the limit. When the target does not cover a
  waiting request, the grant is what that request needs (with the broker's
  reservations), up to what is left, rather than everything that is left.
  A lease is also cut to what is left when overruns have used it, which
  keeps the bound below. The `leased` total is summed from the live lease
  records in each update instead of being kept as a counter, so a dead
  broker's lease cannot leave it wrong; expired leases are dropped by the
  update that finds them. Times are the store's (`TIME` in Redis).
- **The overshoot bound, corrected.** Committed usage stays within the
  budget plus N × `max_concurrent_requests` × the largest overrun of one
  request. A broker that dies, though, loses usage it metered but had not
  reported, and its expired lease returns that amount to the group, where
  it can be spent again: actual spend can exceed the bound by that usage
  (at most its lease plus its in-flight overruns) per crash. It is not
  merely lost from the accounting, as the proposal says.
- **Store loss.** As proposed, with one addition: while a broker's lease is
  still valid but its last report failed, a request that does not fit the
  lease gets `503` (`budget_store_unavailable`) rather than `429`, since no
  top-up can come. A broker refuses to start if it cannot reach the store.
  `on_exceed: warn` admits during a store loss as it admits over budget.
- **Runs.** The run id is the config's `budget_store.run` (default empty).
  A standalone broker does not reset usage when it starts, so restarting
  one broker must not reset the group either; operators change `run` to
  start over. A report from a broker of a superseded run is refused, and
  that broker refuses the agent with `503`.
- **Fleet breaker.** As proposed, with a generation counter next to the
  flag so each broker applies every trip or reset exactly once and
  otherwise keeps its own state; the flag is read once a second. Checking
  the ceiling only in the reporting update, as first built, let a burst
  pass it by whatever was spent within one interval ($3.64 against $2.50
  in the end-to-end script). So the ceiling is also a budget of its own,
  `qontain/<group>/__fleet__` (cost only), leased exactly as agents'
  budgets are: each broker admits a request against the agent's lease and
  its ceiling lease together, under one lock, and every agent registered
  is reserved against it, budgeted or not (agents without a budget get the
  default concurrency cap). A request the ceiling lease cannot cover after
  the top-up wait trips the broker's breaker, and with it the shared flag.
  The ceiling's committed spend therefore has the agents' bound (N ×
  the sum of the agents' concurrency caps × the largest overrun). Its
  reports do not add to the group's `committed_cost`, which the agents'
  reports keep, and which still trips the flag in the reporting update as
  a backstop. Other brokers' unspent ceiling leases count as spent, so a
  broker can trip before the committed spend reaches the ceiling. Without
  a store the broker's ledger keeps running totals of the ceiling's agents'
  recorded cost and reservations, and admission checks them the same way;
  the two-second watcher stays as a backstop for metered overruns and for
  usage recorded by other processes.
- **Scope.** Only `qontain broker` takes a `budget_store`; compose does not
  (open question 1: a compose run is one broker, and its reset on every
  `up` would reset the group). `budget.period` with a store is refused for
  now. Redis Cluster is not supported (the keys of one budget are not
  hash-tagged). Events do not carry a broker id yet, and the store holds
  committed usage and leases but nothing is shown from it in `qontain top`
  or the dashboard (open question 2). Added beyond the proposal:
  `password_env`, `ca_file` and `run`.
- **Tests.** Contract tests run admission against the ledger and against
  leases, and the lease store against memory and a real Redis
  (`QONTAIN_TEST_REDIS_URL`). A property test (`tests/state_budget_store_leased.rs`)
  runs 2-4 in-process brokers on one store with random request sizes,
  metering overruns, a broker crash and a store outage (a TCP relay to Redis
  that is cut), and checks the bound above and that nothing is admitted
  once the store has been gone for longer than the lease TTL; a second one
  drives 2-4 brokers past a cost ceiling and checks its bound and that
  every broker trips. `scripts/multi-broker-e2e.sh` runs three `qontain
  broker` processes on a TLS, password-protected Redis and a fake
  provider, drives them past the budget and the ceiling, and checks both
  bounds, fleet-wide trips and resets, and that leases are returned on
  shutdown.
