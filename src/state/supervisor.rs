use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::fs;
use std::hash::{Hash, Hasher};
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
    /// Absolute path of the state file this was loaded from. Populated by
    /// `list_all`; skipped in (de)serialization since it's derived, not
    /// stored. Lets the kill switch delete the exact file it found.
    #[serde(skip)]
    pub state_file: Option<PathBuf>,
}

fn supervisors_dir() -> Result<PathBuf> {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    let dir = PathBuf::from(home).join(".qontain").join("supervisors");
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// State file path for a compose file: one supervisor per compose file.
pub fn state_path(compose_file: &Path) -> Result<PathBuf> {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    compose_file.hash(&mut hasher);
    Ok(supervisors_dir()?.join(format!("{:016x}.json", hasher.finish())))
}

pub fn write(state: &SupervisorState) -> Result<()> {
    let path = state_path(Path::new(&state.compose_file))?;
    fs::write(&path, serde_json::to_string_pretty(state)?)?;
    Ok(())
}

pub fn read(compose_file: &Path) -> Result<Option<SupervisorState>> {
    let path = state_path(compose_file)?;
    if !path.exists() {
        return Ok(None);
    }
    let content = fs::read_to_string(&path)?;
    Ok(serde_json::from_str(&content).ok())
}

pub fn remove(compose_file: &Path) -> Result<()> {
    let path = state_path(compose_file)?;
    if path.exists() {
        fs::remove_file(&path)?;
    }
    Ok(())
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
        if let Ok(content) = fs::read_to_string(entry.path())
            && let Ok(mut state) = serde_json::from_str::<SupervisorState>(&content)
        {
            state.state_file = Some(entry.path());
            out.push(state);
        }
    }
    Ok(out)
}

/// Remove the exact state file a `SupervisorState` was loaded from (via
/// `list_all`). Falls back to the compose-file-derived path if unknown.
pub fn remove_stale(state: &SupervisorState) -> Result<()> {
    if let Some(path) = &state.state_file {
        if path.exists() {
            fs::remove_file(path)?;
        }
        return Ok(());
    }
    remove(Path::new(&state.compose_file))
}
