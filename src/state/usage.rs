use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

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

    pub fn record(
        &self,
        agent: &str,
        prompt_tokens: u64,
        completion_tokens: u64,
        cost_usd: f64,
        bytes_in: u64,
        bytes_out: u64,
    ) -> Result<()> {
        let mut file = self.load()?;
        let usage = file.agents.entry(agent.to_string()).or_default();
        usage.prompt_tokens += prompt_tokens;
        usage.completion_tokens += completion_tokens;
        usage.cost_usd += cost_usd;
        usage.requests += 1;
        usage.bytes_in += bytes_in;
        usage.bytes_out += bytes_out;
        self.save(&file)
    }

    pub fn record_tool_call(&self, agent: &str) -> Result<()> {
        let mut file = self.load()?;
        file.agents.entry(agent.to_string()).or_default().tool_calls += 1;
        self.save(&file)
    }

    pub fn get(&self, agent: &str) -> Result<AgentUsage> {
        Ok(self.load()?.agents.get(agent).cloned().unwrap_or_default())
    }

    pub fn reset(&self, agent: &str) -> Result<()> {
        let mut file = self.load()?;
        file.agents.remove(agent);
        self.save(&file)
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
