//! The MCP parser and policy without a broker, for the fuzz targets: what
//! becomes of one message an agent sends, before the server would be
//! contacted, and of a `tools/list` result a server returns. Not a stable
//! API.

use super::jsonrpc::{Kind, Malformed, Message};
use super::policy::{self, Action};
use super::protocol;
use super::refusal::{Reason, Refusal};
use serde_json::{Map, Value};

/// What the broker does with one message from an agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// A request or notification relayed as it is, or `tools/list`.
    Relayed {
        method: String,
        request_sha256: String,
    },
    /// A `tools/call` of an allowlisted tool with arguments its schema
    /// accepts.
    Called {
        tool: String,
        request_sha256: String,
    },
    /// Refused with this JSON-RPC error code and `data.qontain.reason`.
    Refused { code: i64, reason: &'static str },
}

/// The verdict on `body` from an agent allowed `allowed`, a called tool's
/// definition having `input_schema`.
pub fn agent_message(body: &[u8], allowed: &[String], input_schema: Option<&Value>) -> Verdict {
    let message = match Message::parse(body) {
        Ok(message) => message,
        Err(Malformed::NotJson) => return refused(Reason::ParseError),
        Err(Malformed::NotJsonRpc) => return refused(Reason::InvalidRequest),
    };
    let method = message.method().unwrap_or_default().to_string();
    let action = match &message.kind {
        Kind::Request { .. } => policy::request_action(&method),
        Kind::Notification => policy::notification_action(&method),
        Kind::Response { .. } => return refused(Reason::InvalidRequest),
    };
    let request_sha256 = protocol::canonical_sha256(&message);
    match action {
        Action::Refuse(refusal) => refused(refusal.reason),
        Action::Forward | Action::ListTools => Verdict::Relayed {
            method,
            request_sha256,
        },
        Action::CallTool => match called_tool(&message, allowed, input_schema) {
            Ok(tool) => Verdict::Called {
                tool,
                request_sha256,
            },
            Err(refusal) => refused(refusal.reason),
        },
    }
}

/// The tool a `tools/call` may call, as the broker checks it.
fn called_tool(
    message: &Message,
    allowed: &[String],
    input_schema: Option<&Value>,
) -> Result<String, Refusal> {
    let tool = policy::check_tool(message.name(), allowed)?;
    let arguments = match message.params().and_then(|p| p.get("arguments")) {
        None => Map::new(),
        Some(Value::Object(arguments)) => arguments.clone(),
        Some(_) => {
            return Err(Refusal::new(
                Reason::ArgumentsInvalid,
                "arguments must be an object",
            ));
        }
    };
    policy::check_arguments(&tool, input_schema, &arguments)?;
    Ok(tool)
}

fn refused(reason: Reason) -> Verdict {
    Verdict::Refused {
        code: reason.code(),
        reason: reason.as_str(),
    }
}

/// Cut a server's `tools/list` result to `allowed`, as the broker does:
/// the names of the tools kept and of those removed.
pub fn list_tools(result: &mut Value, allowed: &[String]) -> (Vec<String>, Vec<String>) {
    let filtered = policy::filter_tools(result, allowed);
    let kept = filtered.kept.into_iter().map(|(name, _)| name).collect();
    (kept, filtered.removed)
}

#[cfg(test)]
mod tests;
