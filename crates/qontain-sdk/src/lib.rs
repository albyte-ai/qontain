//! qontain-sdk: Build agents that run inside qontain containers.
//!
//! This SDK provides the interface between your agent code and the qontain runtime.
//! It serves the agent's ports (with a health check) and talks to the qontain
//! broker: brokered tool calls, channel messages to other agents, and egress URLs.

pub mod agent;
pub mod broker;
pub mod port;
pub mod tools;

pub use agent::{Agent, AgentBuilder};
pub use broker::{Broker, BrokerError, DenialKind};
pub use port::{Port, PortHandler};
