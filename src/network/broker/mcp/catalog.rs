//! The tool definitions each agent was last shown by each server, which
//! a `tools/call` is checked against.

use serde_json::{Map, Value};
use std::collections::HashMap;
use std::sync::Mutex;

/// (agent, server)
type Key = (String, String);
/// Tool name -> definition.
type Listed = HashMap<String, Map<String, Value>>;

/// What the catalog knows about a tool.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Known {
    /// No `tools/list` result has been seen for this agent and server.
    Nothing,
    /// The server's last list does not have the tool.
    Unlisted,
    Listed(Map<String, Value>),
}

/// Allowlisted tool definitions by agent and server.
#[derive(Debug, Default)]
pub(super) struct Catalog {
    tools: Mutex<HashMap<Key, Listed>>,
}

impl Catalog {
    /// Record one `tools/list` page. The first page (a request without a
    /// cursor) starts the list over.
    pub fn record(
        &self,
        agent: &str,
        server: &str,
        first_page: bool,
        tools: &[(String, Map<String, Value>)],
    ) {
        let mut all = self.tools.lock().unwrap_or_else(|p| p.into_inner());
        let listed = all
            .entry((agent.to_string(), server.to_string()))
            .or_default();
        if first_page {
            listed.clear();
        }
        listed.extend(tools.iter().cloned());
    }

    /// What the last list said about `tool`.
    pub fn lookup(&self, agent: &str, server: &str, tool: &str) -> Known {
        let all = self.tools.lock().unwrap_or_else(|p| p.into_inner());
        match all.get(&(agent.to_string(), server.to_string())) {
            None => Known::Nothing,
            Some(listed) => listed
                .get(tool)
                .cloned()
                .map_or(Known::Unlisted, Known::Listed),
        }
    }
}

#[cfg(test)]
mod tests;
