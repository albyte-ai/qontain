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
