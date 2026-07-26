use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// One record in the flight recorder. Every semantically meaningful thing
/// that happens in a run — an egress request, a tool call, a channel
/// message, an agent lifecycle change — becomes one Event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub seq: u64,
    pub ts_ms: u64,
    pub kind: String,
    pub agent: String,
    #[serde(default)]
    pub detail: serde_json::Value,
}

pub mod kind {
    pub const AGENT_STARTED: &str = "agent_started";
    pub const EGRESS: &str = "egress";
    pub const EGRESS_DENIED: &str = "egress_denied";
    pub const TOOL_CALL: &str = "tool_call";
    pub const CHANNEL_MESSAGE: &str = "channel_message";
}

/// Append-only JSONL event log, one file per run under
/// `~/.qontain/events/<run-id>.jsonl`. Appends are serialized through a
/// mutex; each event is a single line so a crashed run leaves at most one
/// truncated final line.
pub struct EventLog {
    file: Mutex<fs::File>,
    seq: AtomicU64,
    run_id: String,
}

impl EventLog {
    pub fn events_dir() -> Result<PathBuf> {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let dir = PathBuf::from(home).join(".qontain").join("events");
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    /// Validate a run id before it is ever used to build a filesystem path.
    /// A run id maps directly to `events/<run_id>.jsonl`, so without this an
    /// absolute or `..`-bearing id would let `create`/`read` write or read
    /// arbitrary files (PathBuf::join replaces the base on an absolute rhs).
    /// Allow only the shapes qontain itself generates: alphanumerics, '-',
    /// '_', bounded length.
    pub fn validate_run_id(run_id: &str) -> Result<()> {
        if run_id.is_empty() || run_id.len() > 128 {
            anyhow::bail!("Invalid run id '{}': must be 1-128 characters", run_id);
        }
        if !run_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            anyhow::bail!(
                "Invalid run id '{}': only alphanumerics, '-', and '_' are allowed",
                run_id
            );
        }
        Ok(())
    }

    /// Keep at most this many run logs; older ones are pruned on create.
    /// Prevents ~/.qontain/events from growing without bound (one file per
    /// `compose up`).
    const MAX_RETAINED_RUNS: usize = 100;

    /// Create (or append to) the log for a run.
    pub fn create(run_id: &str) -> Result<Self> {
        Self::validate_run_id(run_id)?;
        let path = Self::events_dir()?.join(format!("{}.jsonl", run_id));
        let log = Self::create_at(run_id, path)?;
        // Best-effort retention: prune oldest runs beyond the cap. Never
        // fail a run because pruning hit an error.
        let _ = Self::prune_old_runs(Self::MAX_RETAINED_RUNS);
        Ok(log)
    }

    /// Delete run logs beyond the newest `keep`, oldest first.
    pub fn prune_old_runs(keep: usize) -> Result<usize> {
        let runs = Self::list_runs()?; // newest first
        if runs.len() <= keep {
            return Ok(0);
        }
        let dir = Self::events_dir()?;
        let mut removed = 0;
        for run in runs.into_iter().skip(keep) {
            let path = dir.join(format!("{}.jsonl", run));
            if fs::remove_file(&path).is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }

    pub fn create_at(run_id: &str, path: PathBuf) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;
        Ok(Self {
            file: Mutex::new(file),
            seq: AtomicU64::new(0),
            run_id: run_id.to_string(),
        })
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    pub fn append(&self, kind: &str, agent: &str, detail: serde_json::Value) {
        let event = Event {
            seq: self.seq.fetch_add(1, Ordering::SeqCst),
            ts_ms: now_ms(),
            kind: kind.to_string(),
            agent: agent.to_string(),
            detail,
        };
        let Ok(line) = serde_json::to_string(&event) else {
            return;
        };
        if let Ok(mut file) = self.file.lock() {
            let _ = writeln!(file, "{}", line);
        }
    }

    /// Read all events for a run. Truncated/corrupt lines are skipped.
    pub fn read(run_id: &str) -> Result<Vec<Event>> {
        Self::validate_run_id(run_id)?;
        let path = Self::events_dir()?.join(format!("{}.jsonl", run_id));
        Self::read_at(&path)
    }

    pub fn read_at(path: &PathBuf) -> Result<Vec<Event>> {
        if !path.exists() {
            anyhow::bail!("No event log at {}", path.display());
        }
        let content = fs::read_to_string(path)?;
        Ok(content
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect())
    }

    /// List run ids that have event logs, newest first.
    pub fn list_runs() -> Result<Vec<String>> {
        let dir = Self::events_dir()?;
        let mut runs: Vec<(String, std::time::SystemTime)> = fs::read_dir(&dir)?
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().to_string();
                let run = name.strip_suffix(".jsonl")?.to_string();
                let modified = e.metadata().ok()?.modified().ok()?;
                Some((run, modified))
            })
            .collect();
        runs.sort_by_key(|r| std::cmp::Reverse(r.1));
        Ok(runs.into_iter().map(|(r, _)| r).collect())
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
