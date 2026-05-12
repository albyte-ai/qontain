//! qontain-sdk: Build agents that run inside qontain containers.
//!
//! This SDK provides the interface between your agent code and the qontain runtime.
//! It handles port registration, tool declarations, budget reporting, and health checks.

pub mod agent;
pub mod port;
pub mod tools;

pub use agent::{Agent, AgentBuilder};
pub use port::{Port, PortHandler};
