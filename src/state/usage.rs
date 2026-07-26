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
