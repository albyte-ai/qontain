//! Where the runtime keeps its files, `~/.qontain` by default. Passing a
//! root explicitly keeps tests (and embedders) out of the user's home.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct RuntimePaths {
    root: PathBuf,
}

impl RuntimePaths {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// `$HOME/.qontain`.
    pub fn from_home() -> Self {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        Self::new(PathBuf::from(home).join(".qontain"))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn state_file(&self) -> PathBuf {
        self.root.join("state.json")
    }

    /// The OCI image cache.
    pub fn images(&self) -> PathBuf {
        self.root.join("images")
    }

    /// Per-agent run directories live here, one per agent name.
    pub fn run_root(&self) -> PathBuf {
        self.root.join("run")
    }

    /// `run/<agent>`: the agent's own root filesystem, overlay upper
    /// directory, and broker and published-port sockets.
    pub fn run_dir(&self, agent: &str) -> PathBuf {
        self.run_root().join(agent)
    }
}

/// The OCI image cache under `$HOME`.
pub fn dirs_for_store() -> anyhow::Result<PathBuf> {
    Ok(RuntimePaths::from_home().images())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everything_lives_under_the_root() {
        let paths = RuntimePaths::new("/x/.qontain");
        assert_eq!(paths.state_file(), Path::new("/x/.qontain/state.json"));
        assert_eq!(paths.images(), Path::new("/x/.qontain/images"));
        assert_eq!(paths.run_dir("a"), Path::new("/x/.qontain/run/a"));
    }

    #[test]
    fn the_image_store_is_under_home() {
        assert!(dirs_for_store().unwrap().ends_with(".qontain/images"));
    }
}
