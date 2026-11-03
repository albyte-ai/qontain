use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// Process-global registry of per-path locks. Every `UsageStore` for the
/// same file shares one mutex, so concurrent read-modify-write from many
/// tokio tasks in this process is serialized (the observed 50-writes ->
/// 20-recorded lost-update race). Cross-process safety is added on top via
/// an advisory flock in `with_lock`.
fn path_lock(path: &Path) -> &'static Mutex<()> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, &'static Mutex<()>>>> = OnceLock::new();
    let map = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap();
    guard
        .entry(path.to_path_buf())
        .or_insert_with(|| Box::leak(Box::new(Mutex::new(()))))
}

/// One in-flight egress reservation. Recorded usage only reflects
/// *completed* requests; without also counting the tokens/cost of requests
/// currently in flight, a concurrent burst all passes the admission check
/// before any of them records, overshooting the budget by the burst size
/// (measured: 50x a 1000-token budget).
///
/// Each reservation is an individual, timestamped, uniquely-identified entry
/// (not a per-agent running sum) so that:
///  - `release` can target a specific reservation, making double-release or
///    a lost release a safe no-op rather than corrupting a shared counter;
///  - a reservation whose request hung or whose meter task died is not held
///    forever (which would silently shrink the budget with zero real spend)
///    — stale entries past a TTL are swept on the next admission.
///
/// Reservations are process-local: "in flight" is inherently per-broker.
/// On a broker crash they vanish, which is correct — those requests' TCP
/// connections died with the process, and the authoritative recorded usage
/// on disk survives. We never resurrect dead in-flight counts.
#[derive(Clone, Copy)]
struct Reservation {
    tokens: u64,
    cost: f64,
    created_ms: u64,
}

/// A reservation older than this is presumed dead (hung request or a meter
/// task that never released) and is swept so it stops counting against the
/// budget. Generous enough to cover a slow long-context/streaming response.
const RESERVATION_TTL_MS: u64 = 10 * 60 * 1000; // 10 minutes

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Opaque handle returned by a reserve call; pass it back to `release_egress`
/// to free exactly that reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReservationId(u64);

/// Per-(usage-file, agent) map of live reservations, keyed by id.
type ResMap = HashMap<(PathBuf, String), HashMap<u64, Reservation>>;

fn reservations() -> &'static Mutex<ResMap> {
    static R: OnceLock<Mutex<ResMap>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(HashMap::new()))
}

fn next_reservation_id() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(1);
    SEQ.fetch_add(1, Ordering::Relaxed)
}

/// Sum a bucket's live reservations, dropping any past the TTL. Mutates the
/// bucket in place (sweep) and returns the surviving (tokens, cost) totals.
fn live_totals(bucket: &mut HashMap<u64, Reservation>, now: u64) -> (u64, f64) {
    bucket.retain(|_, r| now.saturating_sub(r.created_ms) < RESERVATION_TTL_MS);
    let tokens = bucket.values().map(|r| r.tokens).sum();
    let cost = bucket.values().map(|r| r.cost).sum();
    (tokens, cost)
}

/// Per-agent accumulated usage, persisted to disk so every qontain process
/// (broker, monitor, inspect) sees the same numbers.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentUsage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cost_usd: f64,
    pub requests: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    #[serde(default)]
    pub tool_calls: u64,
}

impl AgentUsage {
    pub fn total_tokens(&self) -> u64 {
        self.prompt_tokens + self.completion_tokens
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct UsageFile {
    agents: HashMap<String, AgentUsage>,
}

/// File-backed usage store with atomic writes (same pattern as StateStore).
pub struct UsageStore {
    path: PathBuf,
}

impl UsageStore {
    pub fn new() -> Result<Self> {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let path = PathBuf::from(home).join(".qontain").join("usage.json");
        Self::with_path(path)
    }

    pub fn with_path(path: PathBuf) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        Ok(Self { path })
    }

    /// Run `f` as an atomic read-modify-write over the usage file, holding
    /// both the in-process per-path mutex and a cross-process advisory file
    /// lock so concurrent increments can never lose updates.
    fn with_lock<F>(&self, f: F) -> Result<()>
    where
        F: FnOnce(&mut UsageFile),
    {
        let _guard = path_lock(&self.path).lock().unwrap();

        // Advisory lock file next to the data file guards against other
        // qontain processes racing the same store. The Flock guard releases
        // the lock on drop (including on early return / panic).
        let lock_path = self.path.with_extension("lock");
        let lock_file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        let _flock = nix::fcntl::Flock::lock(lock_file, nix::fcntl::FlockArg::LockExclusive)
            .map_err(|(_, e)| anyhow::anyhow!("Failed to acquire usage file lock: {}", e))?;

        let mut file = self.load()?;
        f(&mut file);
        self.save(&file)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        agent: &str,
        prompt_tokens: u64,
        completion_tokens: u64,
        cost_usd: f64,
        bytes_in: u64,
        bytes_out: u64,
    ) -> Result<()> {
        self.with_lock(|file| {
            let usage = file.agents.entry(agent.to_string()).or_default();
            usage.prompt_tokens += prompt_tokens;
            usage.completion_tokens += completion_tokens;
            usage.cost_usd += cost_usd;
            usage.requests += 1;
            usage.bytes_in += bytes_in;
            usage.bytes_out += bytes_out;
        })
    }

    pub fn record_tool_call(&self, agent: &str) -> Result<()> {
        self.with_lock(|file| {
            file.agents.entry(agent.to_string()).or_default().tool_calls += 1;
        })
    }

    /// Atomically reserve one tool call against `max_calls` (if set): under
    /// the store lock, check the current count and increment only if still
    /// under budget. Returns true if the call is admitted. This closes the
    /// check-then-increment race where concurrent requests all pass the
    /// check before any of them records (observed: 20 concurrent calls
    /// admitting 12 against a budget of 3).
    pub fn try_reserve_tool_call(&self, agent: &str, max_calls: Option<u64>) -> Result<bool> {
        let mut admitted = false;
        self.with_lock(|file| {
            let usage = file.agents.entry(agent.to_string()).or_default();
            if let Some(max) = max_calls
                && usage.tool_calls >= max
            {
                admitted = false;
                return;
            }
            usage.tool_calls += 1;
            admitted = true;
        })?;
        Ok(admitted)
    }

    pub fn get(&self, agent: &str) -> Result<AgentUsage> {
        Ok(self.load()?.agents.get(agent).cloned().unwrap_or_default())
    }

    /// Atomically admit an egress request against token/cost ceilings,
    /// counting BOTH recorded usage and currently in-flight reservations.
    /// On success an `est_tokens`/`est_cost` reservation is held until
    /// `release_egress` is called (after the response), closing the
    /// concurrent-burst overshoot. Returns true if admitted.
    ///
    /// The check is done under the same per-path lock as writes so it is
    /// atomic with respect to `record` and other reservations.
    pub fn try_reserve_egress(
        &self,
        agent: &str,
        max_tokens: Option<u64>,
        max_cost: Option<f64>,
        est_tokens: u64,
        est_cost: f64,
    ) -> Result<Option<ReservationId>> {
        let _guard = path_lock(&self.path).lock().unwrap();

        let recorded = self.load()?.agents.get(agent).cloned().unwrap_or_default();

        let key = (self.path.clone(), agent.to_string());
        let now = now_ms();
        let mut res_map = reservations().lock().unwrap();
        let bucket = res_map.entry(key).or_default();
        // Sweep dead reservations before summing, so a hung/leaked request
        // can't keep counting against the budget forever.
        let (held_tokens, held_cost) = live_totals(bucket, now);

        // If already at/over budget on recorded+reserved, deny. Otherwise
        // admit this request and add its estimate to the in-flight tally.
        // The estimate makes admission pessimistic: a request may reserve
        // more than it ends up using, which is reconciled on release.
        let projected_tokens = recorded.total_tokens() + held_tokens;
        let projected_cost = recorded.cost_usd + held_cost;

        if max_tokens.is_some_and(|m| projected_tokens >= m)
            || max_cost.is_some_and(|m| projected_cost >= m)
        {
            return Ok(None);
        }

        let id = next_reservation_id();
        bucket.insert(
            id,
            Reservation {
                tokens: est_tokens.max(1), // never reserve zero
                cost: est_cost,
                created_ms: now,
            },
        );
        Ok(Some(ReservationId(id)))
    }

    /// Unconditionally hold an egress reservation without a budget check.
    /// Used for `on_exceed: warn`, where an over-budget request is allowed
    /// through (soft limit) but must still be counted so accounting and the
    /// eventual `release_egress` stay balanced.
    pub fn force_reserve_egress(
        &self,
        agent: &str,
        est_tokens: u64,
        est_cost: f64,
    ) -> ReservationId {
        let key = (self.path.clone(), agent.to_string());
        let id = next_reservation_id();
        reservations()
            .lock()
            .unwrap()
            .entry(key)
            .or_default()
            .insert(
                id,
                Reservation {
                    tokens: est_tokens.max(1),
                    cost: est_cost,
                    created_ms: now_ms(),
                },
            );
        ReservationId(id)
    }

    /// Release a specific reservation (call once per admitted request, after
    /// the response is metered). Targeting the exact id makes a double
    /// release or a never-arriving release a safe no-op — no shared counter
    /// to corrupt.
    pub fn release_egress(&self, agent: &str, id: ReservationId) {
        let key = (self.path.clone(), agent.to_string());
        let mut res_map = reservations().lock().unwrap();
        if let Some(bucket) = res_map.get_mut(&key) {
            bucket.remove(&id.0);
            if bucket.is_empty() {
                res_map.remove(&key);
            }
        }
    }

    /// Number of live reservations currently held for an agent (test/inspect).
    pub fn reservation_count(&self, agent: &str) -> usize {
        let key = (self.path.clone(), agent.to_string());
        reservations()
            .lock()
            .unwrap()
            .get(&key)
            .map(|b| b.len())
            .unwrap_or(0)
    }

    /// Test-only: backdate every live reservation for an agent so it appears
    /// older than the TTL, simulating a hung request / leaked reservation.
    #[cfg(test)]
    pub fn age_reservations_for_test(&self, agent: &str) {
        let key = (self.path.clone(), agent.to_string());
        if let Some(bucket) = reservations().lock().unwrap().get_mut(&key) {
            for r in bucket.values_mut() {
                r.created_ms = r.created_ms.saturating_sub(RESERVATION_TTL_MS + 1000);
            }
        }
    }

    /// Recorded usage of every agent.
    pub fn all(&self) -> Result<HashMap<String, AgentUsage>> {
        Ok(self.load()?.agents)
    }

    pub fn reset(&self, agent: &str) -> Result<()> {
        self.with_lock(|file| {
            file.agents.remove(agent);
        })
    }

    fn load(&self) -> Result<UsageFile> {
        if !self.path.exists() {
            return Ok(UsageFile::default());
        }
        let content = fs::read_to_string(&self.path)?;
        serde_json::from_str(&content).map_err(|e| anyhow::anyhow!("Corrupt usage file: {}", e))
    }

    fn save(&self, file: &UsageFile) -> Result<()> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

        let content = serde_json::to_string_pretty(file)?;
        let tmp = self.path.with_extension(format!(
            "tmp.{}.{}",
            std::process::id(),
            WRITE_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(&tmp, &content)?;
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

#[cfg(test)]
mod reservation_tests {
    use super::*;

    fn store() -> (UsageStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let s = UsageStore::with_path(dir.path().join("u.json")).unwrap();
        (s, dir)
    }

    #[test]
    fn leaked_reservation_is_swept_after_ttl_freeing_budget() {
        // A request reserves a big estimate against a tight budget, then its
        // release never arrives (hung request / dead meter task). Before the
        // TTL sweep this would block the budget forever with zero real spend.
        let (s, _d) = store();
        let agent = "leaky";

        // Budget 1000 tokens; reserve ~4096 (a request's max_tokens estimate).
        let first = s
            .try_reserve_egress(agent, Some(1000), None, 4096, 0.0)
            .unwrap();
        assert!(first.is_some(), "first request admitted");
        // A second request is now correctly denied (in-flight reservation
        // already projects over budget).
        assert!(
            s.try_reserve_egress(agent, Some(1000), None, 4096, 0.0)
                .unwrap()
                .is_none(),
            "second request denied while first is in flight"
        );
        assert_eq!(s.reservation_count(agent), 1);

        // Simulate the first request hanging past the TTL (release lost).
        s.age_reservations_for_test(agent);

        // Next admission sweeps the stale reservation and succeeds again —
        // the budget is not permanently consumed by a dead request.
        let recovered = s
            .try_reserve_egress(agent, Some(1000), None, 4096, 0.0)
            .unwrap();
        assert!(
            recovered.is_some(),
            "stale reservation not swept — budget leaked"
        );
        assert_eq!(
            s.reservation_count(agent),
            1,
            "only the fresh reservation remains"
        );
    }

    #[test]
    fn double_and_lost_release_are_safe_noops() {
        let (s, _d) = store();
        let agent = "a";
        let id = s
            .try_reserve_egress(agent, Some(100_000), None, 10, 0.0)
            .unwrap()
            .unwrap();
        assert_eq!(s.reservation_count(agent), 1);

        s.release_egress(agent, id);
        assert_eq!(s.reservation_count(agent), 0);
        // Double release: no panic, no underflow, still zero.
        s.release_egress(agent, id);
        assert_eq!(s.reservation_count(agent), 0);
    }

    #[test]
    fn independent_reservations_release_individually() {
        // Two concurrent requests hold separate ids; releasing one must not
        // free the other (the old shared-counter design could over-release).
        let (s, _d) = store();
        let agent = "a";
        let id1 = s
            .try_reserve_egress(agent, Some(100_000), None, 10, 0.0)
            .unwrap()
            .unwrap();
        let _id2 = s
            .try_reserve_egress(agent, Some(100_000), None, 10, 0.0)
            .unwrap()
            .unwrap();
        assert_eq!(s.reservation_count(agent), 2);
        s.release_egress(agent, id1);
        assert_eq!(
            s.reservation_count(agent),
            1,
            "releasing one freed the other"
        );
    }
}
