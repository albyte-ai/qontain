//! Where detached runs write their output.

use anyhow::Result;
use std::path::PathBuf;

const LOGS_DIR: &str = "logs";

/// `~/.qontain/logs`, private to the user: detached agents' and compose
/// supervisors' output.
pub fn log_dir() -> Result<PathBuf> {
    crate::state::paths::qontain_subdir(LOGS_DIR)
}
