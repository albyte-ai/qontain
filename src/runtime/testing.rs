//! Runtimes that start nothing, for tests and for the CLI's
//! `QONTAIN_MOCK_RUNTIME=1` mode, which the CLI tests drive.
//!
//! These are compiled into every build only because the CLI selects
//! `MockRuntime` at run time; once the CLI tests stop relying on the
//! environment switch this module can move behind `cfg(test)` or a
//! `test-util` feature.

use super::{AgentInspectInfo, AgentInstance, Runtime, StartConfig};
use crate::spec::AgentSpec;
use anyhow::Result;
use async_trait::async_trait;
use std::sync::Mutex;

/// Whether `QONTAIN_MOCK_RUNTIME=1` asks for a runtime that starts nothing.
/// The one place that reads it.
pub fn mock_mode() -> bool {
    std::env::var("QONTAIN_MOCK_RUNTIME").is_ok_and(|v| v == "1")
}

/// Canned answers for the CLI's display paths.
pub struct MockRuntime {
    pub agents: Vec<AgentInstance>,
    pub inspect_result: Option<AgentInspectInfo>,
}

#[async_trait]
impl Runtime for MockRuntime {
    async fn start_agent(&self, _spec: &AgentSpec, _config: &StartConfig) -> Result<String> {
        Ok(uuid::Uuid::new_v4().to_string())
    }

    async fn stop_agent(&self, _id_or_name: &str, _force: bool, _timeout: u64) -> Result<()> {
        Ok(())
    }

    async fn list_agents(&self, _include_stopped: bool) -> Result<Vec<AgentInstance>> {
        Ok(self.agents.clone())
    }

    async fn logs(
        &self,
        _id_or_name: &str,
        _follow: bool,
        _tail: &str,
        _ports_only: bool,
    ) -> Result<()> {
        Ok(())
    }

    async fn inspect(&self, _id_or_name: &str) -> Result<AgentInspectInfo> {
        match &self.inspect_result {
            Some(info) => Ok(info.clone()),
            None => anyhow::bail!("No running agent found"),
        }
    }

    async fn attach(&self, _container_id: &str) -> Result<()> {
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeEvent {
    /// An agent started, by name; its id is `id-<name>`.
    Started(String),
    /// An agent was stopped, by the id or name it was stopped with.
    Stopped(String),
}

/// Records what the orchestrator asks of it. Starting `fail_on` fails;
/// starting `hang_on` never completes.
#[derive(Default)]
pub struct RecordingRuntime {
    events: Mutex<Vec<RuntimeEvent>>,
    fail_on: Option<String>,
    hang_on: Option<String>,
}

impl RecordingRuntime {
    pub fn failing_on(name: &str) -> Self {
        Self {
            fail_on: Some(name.to_string()),
            ..Default::default()
        }
    }

    pub fn hanging_on(name: &str) -> Self {
        Self {
            hang_on: Some(name.to_string()),
            ..Default::default()
        }
    }

    pub fn events(&self) -> Vec<RuntimeEvent> {
        self.events.lock().unwrap().clone()
    }

    pub fn started(&self) -> Vec<String> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                RuntimeEvent::Started(name) => Some(name),
                RuntimeEvent::Stopped(_) => None,
            })
            .collect()
    }

    pub fn stopped(&self) -> Vec<String> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                RuntimeEvent::Stopped(id) => Some(id),
                RuntimeEvent::Started(_) => None,
            })
            .collect()
    }
}

#[async_trait]
impl Runtime for RecordingRuntime {
    async fn start_agent(&self, _spec: &AgentSpec, config: &StartConfig) -> Result<String> {
        if self.hang_on.as_deref() == Some(config.name.as_str()) {
            std::future::pending::<()>().await;
        }
        anyhow::ensure!(
            self.fail_on.as_deref() != Some(config.name.as_str()),
            "injected start failure for {}",
            config.name
        );
        self.events
            .lock()
            .unwrap()
            .push(RuntimeEvent::Started(config.name.clone()));
        Ok(format!("id-{}", config.name))
    }

    async fn stop_agent(&self, id_or_name: &str, _force: bool, _timeout: u64) -> Result<()> {
        self.events
            .lock()
            .unwrap()
            .push(RuntimeEvent::Stopped(id_or_name.to_string()));
        Ok(())
    }

    async fn list_agents(&self, _include_stopped: bool) -> Result<Vec<AgentInstance>> {
        Ok(Vec::new())
    }

    async fn logs(&self, _: &str, _: bool, _: &str, _: bool) -> Result<()> {
        Ok(())
    }

    async fn inspect(&self, id_or_name: &str) -> Result<AgentInspectInfo> {
        anyhow::bail!("{id_or_name} not found")
    }

    async fn attach(&self, _container_id: &str) -> Result<()> {
        Ok(())
    }
}
