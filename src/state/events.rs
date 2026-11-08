use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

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
    /// SHA-256 (hex) of the log line before this one; [`GENESIS_HASH`] for
    /// the first. Absent in logs written before the chain existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_hash: Option<String>,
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
    /// The run reached its byte cap: later events carry no bodies.
    RecorderTruncated,
    /// Strict replay met a request the recording does not have.
    ReplayDivergence,
}

impl EventKind {
    pub const ALL: [EventKind; 7] = [
        EventKind::Egress,
        EventKind::EgressDenied,
        EventKind::ToolCall,
        EventKind::ChannelMessage,
        EventKind::Tunnel,
        EventKind::RecorderTruncated,
        EventKind::ReplayDivergence,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::Egress => "egress",
            EventKind::EgressDenied => "egress_denied",
            EventKind::ToolCall => "tool_call",
            EventKind::ChannelMessage => "channel_message",
            EventKind::Tunnel => "tunnel",
            EventKind::RecorderTruncated => "recorder_truncated",
            EventKind::ReplayDivergence => "replay_divergence",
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
    /// Strict replay refused a request the recording does not match.
    ReplayDiverged,
}

impl Outcome {
    pub const ALL: [Outcome; 14] = [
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
        Outcome::ReplayDiverged,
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
                | Outcome::ReplayDiverged
        )
    }
}

/// The agent of events the recorder writes about itself. Agent names cannot
/// contain `<`.
pub const RECORDER_AGENT: &str = "<recorder>";

/// `prev_hash` of a log's first event.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Bytes recorded per run before bodies are dropped, unless
/// `QONTAIN_EVENTS_MAX_BYTES` says otherwise.
pub const DEFAULT_MAX_BYTES: u64 = 256 << 20;

/// The per-run byte cap configured by `QONTAIN_EVENTS_MAX_BYTES`.
pub fn max_bytes_from(value: Option<&str>) -> u64 {
    value
        .and_then(|v| v.trim().parse().ok())
        .filter(|n| *n > 0)
        .unwrap_or(DEFAULT_MAX_BYTES)
}

/// Hex SHA-256, as recorded for bodies and chained between events.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// What [`EventLog::verify_at`] found.
#[derive(Debug, Default)]
pub struct Verification {
    pub events: usize,
    /// One entry per break in the chain; empty when it is intact.
    pub problems: Vec<String>,
}

impl Verification {
    pub fn intact(&self) -> bool {
        self.problems.is_empty()
    }
}

/// Append-only JSONL event log, one file per run under
/// `~/.qontain/events/<run-id>.jsonl`. Each event is one `write` of one line,
/// so a crashed run leaves at most one truncated final line.
///
/// Each event carries the hash of the line before it (`prev_hash`). Past
/// its byte cap the log keeps recording metadata without bodies (the
/// `*_body` fields), and says so once with a `recorder_truncated` event.
pub struct EventLog {
    writer: Mutex<Writer>,
    run_id: String,
    path: PathBuf,
    max_bytes: u64,
    /// Whether the last write failed.
    failing: AtomicBool,
}

struct Writer {
    file: fs::File,
    next_seq: u64,
    prev_hash: String,
    bytes: u64,
    bodies_dropped: bool,
}

impl Writer {
    fn write(&mut self, event: &Event) -> std::io::Result<()> {
        let mut line = serde_json::to_vec(event).map_err(std::io::Error::other)?;
        let hash = sha256_hex(&line);
        line.push(b'\n');
        self.file.write_all(&line)?;
        self.next_seq += 1;
        self.prev_hash = hash;
        self.bytes += line.len() as u64;
        Ok(())
    }

    fn event(&self, kind: EventKind, agent: &str, detail: serde_json::Value) -> Event {
        Event {
            seq: self.next_seq,
            ts_ms: now_ms(),
            kind,
            agent: agent.to_string(),
            detail,
            prev_hash: Some(self.prev_hash.clone()),
        }
    }
}

fn has_body(detail: &serde_json::Value) -> bool {
    detail
        .as_object()
        .is_some_and(|map| map.keys().any(|k| k.ends_with("_body")))
}

fn drop_bodies(detail: &mut serde_json::Value) {
    if let Some(map) = detail.as_object_mut() {
        map.retain(|key, _| !key.ends_with("_body"));
        map.insert("bodies_dropped".into(), true.into());
    }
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

    /// Open the log at `path`, continuing its sequence numbers and hash
    /// chain if it already has events. The byte cap comes from
    /// `QONTAIN_EVENTS_MAX_BYTES`.
    pub fn create_at(run_id: &str, path: PathBuf) -> Result<Self> {
        if let Some(parent) = path.parent() {
            super::paths::create_private_dir(parent)?;
        }
        let (mut next_seq, mut prev_hash, mut bodies_dropped) =
            (0, GENESIS_HASH.to_string(), false);
        let existing = fs::metadata(&path)
            .is_ok_and(|m| m.is_file())
            .then(|| fs::read(&path).ok())
            .flatten()
            .unwrap_or_default();
        for line in existing.split(|b| *b == b'\n') {
            let Ok(event) = serde_json::from_slice::<Event>(line) else {
                continue;
            };
            next_seq = next_seq.max(event.seq + 1);
            prev_hash = sha256_hex(line);
            bodies_dropped |= event.kind == EventKind::RecorderTruncated;
        }
        let mut file = super::paths::open_private_append(&path)?;
        let mut bytes = existing.len() as u64;
        // A crash can leave a cut-off last line; start the next on its own.
        if existing.last().is_some_and(|b| *b != b'\n') {
            file.write_all(b"\n")?;
            bytes += 1;
        }
        Ok(Self {
            writer: Mutex::new(Writer {
                file,
                next_seq,
                prev_hash,
                bytes,
                bodies_dropped,
            }),
            run_id: run_id.to_string(),
            path,
            max_bytes: max_bytes_from(std::env::var("QONTAIN_EVENTS_MAX_BYTES").ok().as_deref()),
            failing: AtomicBool::new(false),
        })
    }

    /// Cap the bytes this run records before bodies are dropped.
    pub fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = max_bytes.max(1);
        self
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// Whether the last write succeeded.
    pub fn healthy(&self) -> bool {
        !self.failing.load(Ordering::SeqCst)
    }

    /// Record one event, logging a failure. See [`Self::try_append`].
    pub fn append(
        &self,
        kind: EventKind,
        outcome: Outcome,
        agent: &str,
        detail: serde_json::Value,
    ) {
        let _ = self.try_append(kind, outcome, agent, detail);
    }

    /// Record one event. The outcome is stored as `detail.outcome`.
    pub fn try_append(
        &self,
        kind: EventKind,
        outcome: Outcome,
        agent: &str,
        mut detail: serde_json::Value,
    ) -> Result<()> {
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
        let mut writer = self.writer.lock().unwrap_or_else(|p| p.into_inner());
        // Sequence numbers and hashes are taken under the lock, so the
        // file's lines are in sequence order and chain one to the next.
        let written = (|| {
            if has_body(&detail) {
                let size = serde_json::to_vec(&detail).map_or(0, |v| v.len() as u64);
                if !writer.bodies_dropped && writer.bytes + size > self.max_bytes {
                    let notice = writer.event(
                        EventKind::RecorderTruncated,
                        RECORDER_AGENT,
                        serde_json::json!({
                            "outcome": Outcome::Ok,
                            "max_bytes": self.max_bytes,
                            "bytes": writer.bytes,
                        }),
                    );
                    writer.write(&notice)?;
                    writer.bodies_dropped = true;
                    tracing::warn!(
                        run = %self.run_id, max_bytes = self.max_bytes,
                        "Flight recorder reached its byte cap: recording metadata only from now on"
                    );
                }
                if writer.bodies_dropped {
                    drop_bodies(&mut detail);
                }
            }
            let event = writer.event(kind, agent, detail);
            writer.write(&event)
        })();
        drop(writer);
        self.failing.store(written.is_err(), Ordering::SeqCst);
        written.map_err(|e| {
            tracing::error!(path = %self.path.display(), error = %e, %kind, "Could not write a flight-recorder event");
            anyhow::anyhow!("could not write to the flight recorder at {}: {e}", self.path.display())
        })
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

    /// Check a run's hash chain.
    pub fn verify(run_id: &str) -> Result<Verification> {
        Self::validate_run_id(run_id)?;
        Self::verify_at(&Self::events_dir()?.join(format!("{}.jsonl", run_id)))
    }

    /// Check that every event names the hash of the line before it and the
    /// next sequence number. This shows lines that were edited, removed or
    /// reordered, and lines that are not events; it cannot show events cut
    /// off the end of the log, or a log rewritten as a whole.
    pub fn verify_at(path: &std::path::Path) -> Result<Verification> {
        let content = fs::read(path)
            .map_err(|e| anyhow::anyhow!("Cannot read event log {}: {e}", path.display()))?;
        let mut result = Verification::default();
        let mut prev_hash = GENESIS_HASH.to_string();
        let mut next_seq: Option<u64> = None;
        let lines = content.strip_suffix(b"\n").unwrap_or(&content);
        if lines.is_empty() {
            return Ok(result);
        }
        for (index, line) in lines.split(|b| *b == b'\n').enumerate() {
            let number = index + 1;
            let Ok(event) = serde_json::from_slice::<Event>(line) else {
                result.problems.push(format!(
                    "line {number}: not an event (corrupt or cut short)"
                ));
                continue;
            };
            result.events += 1;
            match &event.prev_hash {
                None => result.problems.push(format!(
                    "line {number} (seq {}): no prev_hash (written before the chain existed)",
                    event.seq
                )),
                Some(hash) if *hash != prev_hash => result.problems.push(format!(
                    "line {number} (seq {}): prev_hash does not match the line before it: a line \
                     was edited, removed or reordered",
                    event.seq
                )),
                Some(_) => {}
            }
            if next_seq.is_some_and(|expected| event.seq != expected) {
                result.problems.push(format!(
                    "line {number}: seq {} follows seq {}",
                    event.seq,
                    next_seq.unwrap_or_default() - 1
                ));
            }
            next_seq = Some(event.seq + 1);
            prev_hash = sha256_hex(line);
        }
        Ok(result)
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

    #[test]
    fn the_byte_cap_comes_from_the_environment_value_or_the_default() {
        assert_eq!(max_bytes_from(None), DEFAULT_MAX_BYTES);
        assert_eq!(max_bytes_from(Some("1024")), 1024);
        assert_eq!(max_bytes_from(Some("0")), DEFAULT_MAX_BYTES);
        assert_eq!(max_bytes_from(Some("big")), DEFAULT_MAX_BYTES);
    }
}
