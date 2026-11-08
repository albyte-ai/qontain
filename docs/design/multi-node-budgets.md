# Budgets across several brokers

Status: proposal. Nothing here is implemented.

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
