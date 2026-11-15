//! `record:`, what the flight recorder keeps of an agent's traffic.

use serde::{Deserialize, Serialize};

/// What the flight recorder keeps of an agent's traffic.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RecordMode {
    /// Targets, status, sizes, usage and SHA-256 hashes of request bodies,
    /// tool arguments and wire messages, without the bodies themselves. A
    /// run recorded this way cannot be replayed.
    Metadata,
    /// Also the first 256 KiB of every request and response body, tool
    /// argument and result, and wire message.
    #[default]
    Full,
}

impl RecordMode {
    /// Whether bodies are recorded.
    pub fn is_full(&self) -> bool {
        *self == RecordMode::Full
    }
}
