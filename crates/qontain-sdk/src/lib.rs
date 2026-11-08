//! qontain-sdk: Build agents that run inside qontain containers.
//!
//! This SDK provides the interface between your agent code and the qontain runtime.
//! It serves the agent's ports (with a health check) and talks to the qontain
//! broker: brokered tool calls, channel messages to other agents, and egress URLs.
//!
//! The Python and TypeScript SDKs offer the same pieces; see their READMEs
//! for how the names map.

pub mod agent;
pub mod broker;
pub mod wire;

pub use agent::{Agent, AgentBuilder, AgentError, BoundAgent, IntoReply};
pub use broker::{Broker, BrokerError, DenialKind};
pub use wire::{WireVerifier, sign_delivery};
