use anyhow::Result;
use std::path::PathBuf;

/// `~/.qontain/logs`, private to the user: detached agents' and compose
/// supervisors' output.
pub fn log_dir() -> Result<PathBuf> {
    crate::state::paths::qontain_subdir("logs")
}
