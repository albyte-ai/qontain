use anyhow::Result;
use std::fs;
use std::path::PathBuf;

pub fn log_dir() -> Result<PathBuf> {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    let dir = PathBuf::from(home).join(".qontain").join("logs");
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

pub fn log_path_for(agent_name: &str) -> Result<PathBuf> {
    Ok(log_dir()?.join(format!("{}.log", agent_name)))
}

pub fn read_logs(agent_name: &str, tail: usize) -> Result<Vec<String>> {
    let path = log_path_for(agent_name)?;
    if !path.exists() {
        return Ok(vec!["(no logs available)".to_string()]);
    }

    let content = fs::read_to_string(&path)?;
    let lines: Vec<String> = content.lines().map(String::from).collect();

    if lines.len() <= tail {
        Ok(lines)
    } else {
        Ok(lines[lines.len() - tail..].to_vec())
    }
}
