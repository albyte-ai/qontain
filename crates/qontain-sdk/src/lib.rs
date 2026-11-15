//! SDK for agents that run under qontain: [`Agent`] serves the agent's
//! ports (handlers, wire channels and the health check), and [`Broker`]
//! talks to the egress broker (tool calls, messages to other agents and
//! egress URLs).
//!
//! The Python and TypeScript SDKs offer the same pieces; see their READMEs
//! for how the names map.

pub mod agent;
pub mod broker;
pub mod wire;

pub use agent::{Agent, AgentBuilder, AgentError, BoundAgent, IntoReply};
pub use broker::{Broker, BrokerError, DenialKind};
pub use wire::{WireVerifier, sign_delivery};
