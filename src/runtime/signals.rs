//! SIGINT and SIGTERM as values to `select!` on.
//!
//! Registering the handlers up front matters: until a handler is installed
//! the default action kills the process on the spot, skipping every Drop
//! that removes a sandbox, firewall rule or docker network. Register before
//! starting anything, then race the work against `recv`.

use anyhow::Result;
use tokio::signal::unix::{Signal, SignalKind, signal};

/// Handlers for SIGINT and SIGTERM, installed while this lives.
pub struct StopSignals {
    interrupt: Signal,
    terminate: Signal,
}

impl StopSignals {
    /// Install both handlers; from then on neither signal kills the
    /// process.
    pub fn register() -> Result<Self> {
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
        })
    }

    /// The next stop signal's name.
    pub async fn recv(&mut self) -> &'static str {
        tokio::select! {
            _ = self.interrupt.recv() => "SIGINT",
            _ = self.terminate.recv() => "SIGTERM",
        }
    }
}

#[cfg(test)]
mod tests;
