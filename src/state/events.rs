use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// One record in the flight recorder: an egress request, a tool call or a
/// channel message, allowed or not.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub seq: u64,
    pub ts_ms: u64,
    pub kind: EventKind,
    pub agent: String,
    /// Kind-specific fields. Every event the broker writes carries an
    /// `outcome` here (an [`Outcome`] in snake_case).
    #[serde(default)]
    pub detail: serde_json::Value,
}

impl Event {
    pub fn outcome(&self) -> Option<Outcome> {
        serde_json::from_value(self.detail.get("outcome")?.clone()).ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// An egress request that reached the upstream (or the replay cache).
    Egress,
    /// An egress request refused before it reached the upstream.
    EgressDenied,
    ToolCall,
    ChannelMessage,
    /// A CONNECT tunnel, recorded when it closes.
    Tunnel,
}

impl EventKind {
    pub const ALL: [EventKind; 5] = [
        EventKind::Egress,
        EventKind::EgressDenied,
        EventKind::ToolCall,
        EventKind::ChannelMessage,
        EventKind::Tunnel,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::Egress => "egress",
            EventKind::EgressDenied => "egress_denied",
            EventKind::ToolCall => "tool_call",
            EventKind::ChannelMessage => "channel_message",
            EventKind::Tunnel => "tunnel",
        }
    }
}

impl std::fmt::Display for EventKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(self.as_str())
    }
}

impl std::ops::Deref for EventKind {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq<str> for EventKind {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for EventKind {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<String> for EventKind {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other
    }
}

/// What happened to the action an event records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Ok,
    /// Over budget, let through because the budget's `on_exceed` is `warn`.
    AllowedOverBudget,
    DeniedUnknownSource,
    DeniedInvalidHost,
    DeniedNotInAllowlist,
    DeniedBudget,
    /// The tool is not in the agent's `tools_allowed`.
    DeniedNotAllowed,
    DeniedNoWire,
    RejectedSchema,
    RejectedNotJson,
    NoBackend,
    BackendFailed,
    DeliveryFailed,
}

impl Outcome {
    pub const ALL: [Outcome; 13] = [
        Outcome::Ok,
        Outcome::AllowedOverBudget,
        Outcome::DeniedUnknownSource,
        Outcome::DeniedInvalidHost,
        Outcome::DeniedNotInAllowlist,
        Outcome::DeniedBudget,
        Outcome::DeniedNotAllowed,
        Outcome::DeniedNoWire,
        Outcome::RejectedSchema,
        Outcome::RejectedNotJson,
        Outcome::NoBackend,
        Outcome::BackendFailed,
        Outcome::DeliveryFailed,
    ];

    pub fn is_denial(self) -> bool {
        matches!(
            self,
            Outcome::DeniedUnknownSource
                | Outcome::DeniedInvalidHost
                | Outcome::DeniedNotInAllowlist
                | Outcome::DeniedBudget
                | Outcome::DeniedNotAllowed
                | Outcome::DeniedNoWire
                | Outcome::RejectedSchema
                | Outcome::RejectedNotJson
        )
    }
}

/// Append-only JSONL event log, one file per run under
/// `~/.qontain/events/<run-id>.jsonl`. Each event is one `write` of one line,
/// so a crashed run leaves at most one truncated final line.
pub struct EventLog {
    file: Mutex<fs::File>,
    seq: AtomicU64,
    run_id: String,
    path: PathBuf,
}

impl EventLog {
    pub fn events_dir() -> Result<PathBuf> {
        super::paths::qontain_subdir("events")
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
    const MAX_RETAINED_RUNS: usize = 100;

    /// Create (or append to) the log for a run.
    pub fn create(run_id: &str) -> Result<Self> {
        Self::validate_run_id(run_id)?;
        let path = Self::events_dir()?.join(format!("{}.jsonl", run_id));
        let log = Self::create_at(run_id, path)?;
        if let Err(e) = Self::prune_old_runs(Self::MAX_RETAINED_RUNS) {
            tracing::warn!(error = %e, "Could not prune old event logs");
        }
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

    /// Open the log at `path`, continuing its sequence numbers if it already
    /// has events.
    pub fn create_at(run_id: &str, path: PathBuf) -> Result<Self> {
        if let Some(parent) = path.parent() {
            super::paths::create_private_dir(parent)?;
        }
        let next_seq = match Self::read_at(&path) {
            Ok(existing) => existing.iter().map(|e| e.seq + 1).max().unwrap_or(0),
            Err(_) => 0,
        };
        let file = super::paths::open_private_append(&path)?;
        Ok(Self {
            file: Mutex::new(file),
            seq: AtomicU64::new(next_seq),
            run_id: run_id.to_string(),
            path,
        })
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// Record one event. The outcome is stored as `detail.outcome`.
    pub fn append(
        &self,
        kind: EventKind,
        outcome: Outcome,
        agent: &str,
        mut detail: serde_json::Value,
    ) {
        match &mut detail {
            serde_json::Value::Object(map) => {
                map.insert(
                    "outcome".into(),
                    serde_json::to_value(outcome).unwrap_or_default(),
                );
            }
            other => {
                *other = serde_json::json!({ "outcome": outcome, "value": other.take() });
            }
        }
        let mut file = self.file.lock().unwrap_or_else(|p| p.into_inner());
        // The sequence number is taken under the lock so the file's lines
        // are in sequence order.
        let event = Event {
            seq: self.seq.fetch_add(1, Ordering::SeqCst),
            ts_ms: now_ms(),
            kind,
            agent: agent.to_string(),
            detail,
        };
        let mut line = match serde_json::to_vec(&event) {
            Ok(line) => line,
            Err(e) => {
                tracing::error!(error = %e, %kind, "Could not serialize a flight-recorder event");
                return;
            }
        };
        line.push(b'\n');
        if let Err(e) = file.write_all(&line) {
            tracing::error!(path = %self.path.display(), error = %e, %kind, "Could not write a flight-recorder event");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_and_outcomes_serialize_as_snake_case() {
        for kind in EventKind::ALL {
            assert_eq!(
                serde_json::to_value(kind).unwrap(),
                serde_json::Value::String(kind.as_str().into())
            );
            assert_eq!(format!("{kind:<20}|").len(), 21);
        }
        assert_eq!(
            serde_json::to_value(Outcome::AllowedOverBudget).unwrap(),
            "allowed_over_budget"
        );
        assert!(Outcome::DeniedBudget.is_denial());
        assert!(!Outcome::AllowedOverBudget.is_denial());
    }

    #[test]
    fn the_dashboard_highlights_every_outcome_that_is_not_plain_success() {
        let app = include_str!("../dashboard/assets/app.js");
        for outcome in Outcome::ALL {
            let name = serde_json::to_value(outcome).unwrap();
            let quoted = format!("\"{}\"", name.as_str().unwrap());
            assert_eq!(
                app.contains(&quoted),
                outcome != Outcome::Ok,
                "dashboard highlight list out of sync for {quoted}"
            );
        }
        assert!(app.contains("\"egress_denied\""));
    }

    #[test]
    fn a_non_object_detail_is_kept_next_to_the_outcome() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("r.jsonl");
        let log = EventLog::create_at("r", path.clone()).unwrap();
        log.append(EventKind::ToolCall, Outcome::Ok, "a", serde_json::json!(5));
        let events = EventLog::read_at(&path).unwrap();
        assert_eq!(events[0].outcome(), Some(Outcome::Ok));
        assert_eq!(events[0].detail["value"], 5);
    }
}
