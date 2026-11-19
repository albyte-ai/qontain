//! Runtimes that start nothing, for tests and for the CLI's
//! `QONTAIN_MOCK_RUNTIME=1` mode, which the CLI tests drive.
//!
//! These are compiled into every build because the CLI selects
//! `MockRuntime` at run time.

use super::{AgentInspectInfo, AgentInstance, Runtime, StartConfig};
use crate::spec::AgentSpec;
use anyhow::Result;
use async_trait::async_trait;
use std::sync::Mutex;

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
    starts: Mutex<Vec<(AgentSpec, StartConfig)>>,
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

    /// The spec and config of each agent started, in order.
    pub fn starts(&self) -> Vec<(AgentSpec, StartConfig)> {
        self.starts.lock().unwrap().clone()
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
    async fn start_agent(&self, spec: &AgentSpec, config: &StartConfig) -> Result<String> {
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
        self.starts
            .lock()
            .unwrap()
            .push((spec.clone(), config.clone()));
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

    async fn inspect(&self, id_or_name: &str) -> Result<AgentInspectInfo> {
        anyhow::bail!("{id_or_name} not found")
    }

    async fn attach(&self, _container_id: &str) -> Result<()> {
        Ok(())
    }
}

/// Record every event at every level, and print none, for the rest of the
/// test binary: what a test runs it also logs, as a run with `RUST_LOG`
/// set would.
#[cfg(test)]
pub(crate) fn trace_everything() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(std::io::sink)
        .try_init();
}

#[cfg(test)]
#[derive(Clone, Default)]
struct Captured(std::sync::Arc<Mutex<Vec<u8>>>);

#[cfg(test)]
impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What `f` logs on this thread, as text.
#[cfg(test)]
pub(crate) fn logs_of(f: impl FnOnce()) -> String {
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, f);
    String::from_utf8(captured.0.lock().unwrap().clone()).unwrap()
}

#[cfg(test)]
mod tests;
