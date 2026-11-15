use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Record of a running compose supervisor (the background process that
/// keeps the egress broker, flight recorder, and budget monitor alive
/// after `compose up --detach`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupervisorState {
    pub pid: u32,
    pub broker_port: Option<u16>,
    pub compose_file: String,
    pub started_at: u64,
    /// The state file this was loaded from (set by `read` and `list_all`,
    /// never stored), so the kill switch deletes the exact file it found.
    #[serde(skip)]
    pub state_file: Option<PathBuf>,
}

fn supervisors_dir() -> Result<PathBuf> {
    super::paths::qontain_subdir("supervisors")
}

/// State file path for a compose file: one supervisor per compose file. The
/// name is a stable hash of the canonical path, so every qontain build and
/// every spelling of the same path finds the same file.
pub fn state_path(compose_file: &Path) -> Result<PathBuf> {
    let canonical = fs::canonicalize(compose_file).unwrap_or_else(|_| compose_file.to_path_buf());
    let hash = fnv1a64(canonical.as_os_str().as_bytes());
    Ok(supervisors_dir()?.join(format!("{hash:016x}.json")))
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

pub fn write(state: &SupervisorState) -> Result<()> {
    let path = state_path(Path::new(&state.compose_file))?;
    super::store::write_atomic(&path, &serde_json::to_vec_pretty(state)?)
}

/// The supervisor recorded for a compose file. A file that exists but does
/// not parse is an error: treating it as "no supervisor" would let a second
/// one start next to a live run.
pub fn read(compose_file: &Path) -> Result<Option<SupervisorState>> {
    let path = state_path(compose_file)?;
    let content = match fs::read(&path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("Failed to read {}", path.display())),
    };
    let mut state: SupervisorState = serde_json::from_slice(&content)
        .with_context(|| format!("Corrupt supervisor state {}", path.display()))?;
    state.state_file = Some(path);
    Ok(Some(state))
}

/// Forget the supervisor recorded for a compose file, if any.
pub fn remove(compose_file: &Path) -> Result<()> {
    remove_if_present(&state_path(compose_file)?)
}

/// Delete `path`; one that is already gone (another `compose down` or
/// `kill-all` got there first) is not an error.
fn remove_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("cannot remove {}", path.display()))
        }
        _ => Ok(()),
    }
}

/// All recorded supervisors on this host (one per compose file). Used by the
/// global kill switch (`qontain kill-all`) to reach every running run.
pub fn list_all() -> Result<Vec<SupervisorState>> {
    let dir = supervisors_dir()?;
    let mut out = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        if entry.path().extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let parsed = fs::read(entry.path())
            .map_err(anyhow::Error::from)
            .and_then(|c| Ok(serde_json::from_slice::<SupervisorState>(&c)?));
        match parsed {
            Ok(mut state) => {
                state.state_file = Some(entry.path());
                out.push(state);
            }
            Err(e) => {
                tracing::warn!(path = %entry.path().display(), error = %e, "Skipping unreadable supervisor state")
            }
        }
    }
    Ok(out)
}

/// Remove the exact state file a `SupervisorState` was loaded from (via
/// `list_all`). Falls back to the compose-file-derived path if unknown.
pub fn remove_stale(state: &SupervisorState) -> Result<()> {
    match &state.state_file {
        Some(path) => remove_if_present(path),
        None => remove(Path::new(&state.compose_file)),
    }
}
