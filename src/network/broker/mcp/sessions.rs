//! Legacy MCP sessions, owned by the broker: the agent gets an id the
//! broker minted, bound to that agent and server, and the server's own id
//! never leaves the broker. Sessions live in memory only, so a broker
//! restart ends them all and the agent's client initializes again.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Every broker-minted session id starts with it.
const ID_PREFIX: &str = "qms-";
/// Sessions one agent may hold; opening one more ends its least recently
/// used, so `initialize` cannot exhaust the broker's memory.
pub(super) const MAX_SESSIONS_PER_AGENT: usize = 8;

#[derive(Debug, Clone)]
struct Session {
    agent: String,
    server: String,
    /// The server's id, absent when the session is a replayed one.
    upstream: Option<String>,
    last_used: Instant,
}

/// The broker's legacy sessions.
#[derive(Debug, Default)]
pub(super) struct Sessions {
    by_id: Mutex<HashMap<String, Session>>,
}

/// A session a request belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Bound {
    pub id: String,
    pub upstream: Option<String>,
}

impl Sessions {
    /// Open a session for `agent` on `server`; its broker id.
    pub fn open(
        &self,
        agent: &str,
        server: &str,
        upstream: Option<String>,
        idle: Duration,
    ) -> String {
        self.open_at(agent, server, upstream, idle, Instant::now())
    }

    fn open_at(
        &self,
        agent: &str,
        server: &str,
        upstream: Option<String>,
        idle: Duration,
        now: Instant,
    ) -> String {
        let id = format!("{ID_PREFIX}{}", uuid::Uuid::new_v4().simple());
        let mut sessions = self.by_id.lock().unwrap_or_else(|p| p.into_inner());
        sessions.retain(|_, s| now.duration_since(s.last_used) < idle);
        let mut own: Vec<(&String, Instant)> = sessions
            .iter()
            .filter(|(_, s)| s.agent == agent)
            .map(|(id, s)| (id, s.last_used))
            .collect();
        own.sort_by_key(|(_, used)| *used);
        let excess = (own.len() + 1).saturating_sub(MAX_SESSIONS_PER_AGENT);
        let evicted: Vec<String> = own
            .iter()
            .take(excess)
            .map(|(id, _)| (*id).clone())
            .collect();
        for old in evicted {
            sessions.remove(&old);
        }
        sessions.insert(
            id.clone(),
            Session {
                agent: agent.to_string(),
                server: server.to_string(),
                upstream,
                last_used: now,
            },
        );
        id
    }

    /// The session `id` names, if it is open, not idle for `idle`, and
    /// belongs to `agent` and `server`; else `None`, whether or not the id
    /// exists. Using a session keeps it open.
    pub fn resolve(&self, id: &str, agent: &str, server: &str, idle: Duration) -> Option<Bound> {
        self.resolve_at(id, agent, server, idle, Instant::now())
    }

    fn resolve_at(
        &self,
        id: &str,
        agent: &str,
        server: &str,
        idle: Duration,
        now: Instant,
    ) -> Option<Bound> {
        let mut sessions = self.by_id.lock().unwrap_or_else(|p| p.into_inner());
        let session = sessions.get_mut(id)?;
        if now.duration_since(session.last_used) >= idle {
            sessions.remove(id);
            return None;
        }
        if session.agent != agent || session.server != server {
            return None;
        }
        session.last_used = now;
        Some(Bound {
            id: id.to_string(),
            upstream: session.upstream.clone(),
        })
    }

    /// End a session: the server ended it, or the agent deleted it.
    pub fn end(&self, id: &str) {
        self.by_id
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(id);
    }
}

#[cfg(test)]
mod tests;
