use anyhow::Result;
use std::fs;
use std::path::PathBuf;

pub fn log_dir() -> Result<PathBuf> {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    let dir = PathBuf::from(home).join(".qontain").join("logs");
    fs::create_dir_all(&dir)?;
    Ok(dir)
}
