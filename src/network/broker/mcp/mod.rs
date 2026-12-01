//! `/mcp/{server}`: the broker as a Streamable HTTP MCP endpoint toward
//! the agent and an MCP client toward the server the operator declared.
//! Every JSON-RPC message is parsed in both directions: an agent sees only
//! its allowlisted tools, calls only those, with arguments its schema
//! accepts and within `max_tool_calls`, never holds the server's
//! credential, and every request is recorded as an MCP call that strict
//! replay can answer offline.
//!
//! Both protocol eras are relayed as the agent's client chose, without
//! translating: the stateless 2026-07-28 revision, and 2025-06-18 and
//! 2025-11-25 with `initialize` and broker-owned sessions. Resources,
//! prompts and every server-initiated request are refused.
//!
//! A server is reached at its URL, or is a stdio server qontain launched,
//! spoken to over its stdin and stdout behind the same checks.

mod call;
mod catalog;
pub mod fuzzing;
mod jsonrpc;
mod policy;
mod protocol;
mod refusal;
mod relay;
mod server;
mod sessions;
mod sse;
mod stdio;
mod upstream;

pub(super) use call::handle_mcp;
pub use server::McpServer;
pub use stdio::StdioConnection;

/// The content type of a JSON body.
const JSON_CONTENT_TYPE: &str = "application/json";
/// The content type of a server-sent event stream.
const EVENT_STREAM: &str = "text/event-stream";

/// What the broker keeps between MCP requests.
#[derive(Debug, Default)]
pub(super) struct McpState {
    sessions: sessions::Sessions,
    catalog: catalog::Catalog,
}
