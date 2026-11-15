//! Where the runtime keeps its files, `~/.qontain` by default. Passing a
//! root explicitly keeps tests (and embedders) out of the user's home.

use std::path::{Path, PathBuf};

const STATE_FILE: &str = "state.json";
const IMAGES_DIR: &str = "images";
const RUN_DIR: &str = "run";

/// The runtime's files under one root directory.
#[derive(Debug, Clone)]
pub struct RuntimePaths {
    root: PathBuf,
}

impl RuntimePaths {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// `$HOME/.qontain`, created private (0700); an error when HOME is
    /// unset rather than a shared directory.
    pub fn from_home() -> anyhow::Result<Self> {
        Ok(Self::new(crate::state::paths::qontain_dir()?))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The record of every agent started, `state.json`.
    pub fn state_file(&self) -> PathBuf {
        self.root.join(STATE_FILE)
    }

    /// The OCI image cache.
    pub fn images(&self) -> PathBuf {
        self.root.join(IMAGES_DIR)
    }

    /// Per-agent run directories live here, one per agent name.
    pub fn run_root(&self) -> PathBuf {
        self.root.join(RUN_DIR)
    }

    /// `run/<agent>`: the agent's own root filesystem, overlay upper
    /// directory, and broker and published-port sockets.
    pub fn run_dir(&self, agent: &str) -> PathBuf {
        self.run_root().join(agent)
    }
}

/// The OCI image cache under `$HOME`.
pub fn dirs_for_store() -> anyhow::Result<PathBuf> {
    Ok(RuntimePaths::from_home()?.images())
}

#[cfg(test)]
mod tests;
