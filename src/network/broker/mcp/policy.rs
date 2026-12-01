//! What the broker does with each MCP method, which tools an agent sees
//! and may call, and the checks a `tools/call` passes before it is sent.

use super::protocol::canonical_json;
use super::refusal::{Reason, Refusal};
use serde_json::{Map, Value};

pub(super) const TOOLS_LIST: &str = "tools/list";
pub(super) const TOOLS_CALL: &str = "tools/call";
pub(super) const SERVER_DISCOVER: &str = "server/discover";

/// Requests relayed as they are, apart from the rewriting every request
/// gets.
const FORWARDED_REQUESTS: [&str; 4] = [
    super::protocol::INITIALIZE,
    SERVER_DISCOVER,
    "ping",
    "logging/setLevel",
];
/// Notifications an agent may send.
const FORWARDED_NOTIFICATIONS: [&str; 2] = ["notifications/initialized", "notifications/cancelled"];
/// Notifications a server may send on a response stream; others are
/// dropped.
const RELAYED_SERVER_NOTIFICATIONS: [&str; 3] = [
    "notifications/progress",
    "notifications/message",
    "notifications/tools/list_changed",
];
/// Method prefixes of MCP features this broker does not relay yet.
const NOT_YET_RELAYED: [&str; 4] = ["resources/", "prompts/", "completion/", "subscriptions/"];

/// Schema keywords that only annotate, removed before arguments are
/// validated so the validator, which refuses keywords it does not know,
/// accepts them: JSON Schema's annotation vocabulary and `x-` extensions.
const ANNOTATION_KEYWORDS: [&str; 6] = [
    "format",
    "readOnly",
    "writeOnly",
    "deprecated",
    "contentMediaType",
    "contentEncoding",
];
const EXTENSION_PREFIX: &str = "x-";

/// The fields of a tool definition its digest covers.
const DIGESTED_FIELDS: [&str; 5] = [
    "name",
    "description",
    "inputSchema",
    "outputSchema",
    "annotations",
];

/// What the broker does with a request or notification.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Action {
    Forward,
    ListTools,
    CallTool,
    Refuse(Refusal),
}

/// The action for a request with `method`.
pub(super) fn request_action(method: &str) -> Action {
    match method {
        TOOLS_LIST => Action::ListTools,
        TOOLS_CALL => Action::CallTool,
        m if FORWARDED_REQUESTS.contains(&m) => Action::Forward,
        m if NOT_YET_RELAYED.iter().any(|p| m.starts_with(p)) => Action::Refuse(Refusal::new(
            Reason::MethodNotAllowed,
            format!("Method not found: {m} is not relayed by the qontain broker"),
        )),
        m => Action::Refuse(Refusal::new(
            Reason::MethodNotAllowed,
            format!("Method not found: {m}"),
        )),
    }
}

/// The action for a notification the agent sends.
pub(super) fn notification_action(method: &str) -> Action {
    if FORWARDED_NOTIFICATIONS.contains(&method) {
        return Action::Forward;
    }
    Action::Refuse(Refusal::new(
        Reason::MethodNotAllowed,
        format!("Method not found: {method} is not relayed by the qontain broker"),
    ))
}

/// Whether a server's notification on a response stream reaches the agent.
pub(super) fn relays_server_notification(method: &str) -> bool {
    RELAYED_SERVER_NOTIFICATIONS.contains(&method)
}

/// Refuse a call to a tool not in `allowed`, as an MCP server refuses a
/// tool it does not have.
pub(super) fn check_tool(name: Option<&str>, allowed: &[String]) -> Result<String, Refusal> {
    let Some(name) = name else {
        return Err(Refusal::new(
            Reason::InvalidRequest,
            "tools/call names no tool (params.name)",
        ));
    };
    if allowed.iter().any(|t| t == name) {
        return Ok(name.to_string());
    }
    Err(unknown_tool(name))
}

/// The refusal of a call to `name`, which the agent was never shown.
pub(super) fn unknown_tool(name: &str) -> Refusal {
    Refusal::new(Reason::ToolNotAllowed, format!("Unknown tool: {name}")).with("name", name)
}

/// Check a call's arguments against the tool's `inputSchema`. Fails closed
/// on a schema the validator cannot apply.
pub(super) fn check_arguments(
    name: &str,
    input_schema: Option<&Value>,
    arguments: &Map<String, Value>,
) -> Result<(), Refusal> {
    let schema = input_schema.map_or(Value::Bool(true), validation_schema);
    let violations = crate::spec::schema::validate(&schema, &Value::Object(arguments.clone()));
    if violations.is_empty() {
        return Ok(());
    }
    Err(Refusal::new(
        Reason::ArgumentsInvalid,
        format!(
            "Invalid arguments for tool {name}: {}",
            violations.join("; ")
        ),
    )
    .with("name", name)
    .with("violations", violations))
}

/// `schema` without annotation keywords, at every place a subschema can
/// be.
fn validation_schema(schema: &Value) -> Value {
    let Value::Object(map) = schema else {
        return schema.clone();
    };
    let mut out = Map::new();
    for (key, value) in map {
        if ANNOTATION_KEYWORDS.contains(&key.as_str()) || key.starts_with(EXTENSION_PREFIX) {
            continue;
        }
        let value = match (key.as_str(), value) {
            ("properties", Value::Object(properties)) => Value::Object(
                properties
                    .iter()
                    .map(|(k, v)| (k.clone(), validation_schema(v)))
                    .collect(),
            ),
            ("items" | "additionalProperties", sub) => validation_schema(sub),
            (_, other) => other.clone(),
        };
        out.insert(key.clone(), value);
    }
    Value::Object(out)
}

/// The SHA-256 of a tool definition's canonical JSON, over the fields that
/// reach the model.
pub(super) fn tool_digest(tool: &Map<String, Value>) -> String {
    let digested: Map<String, Value> = DIGESTED_FIELDS
        .iter()
        .filter_map(|field| tool.get(*field).map(|v| (field.to_string(), v.clone())))
        .collect();
    crate::state::events::sha256_hex(canonical_json(&Value::Object(digested)).as_bytes())
}

/// One `tools/list` page, cut to the allowlisted tools.
#[derive(Debug, Default, PartialEq)]
pub(super) struct FilteredTools {
    /// The allowlisted tools, by name.
    pub kept: Vec<(String, Map<String, Value>)>,
    /// The names of the tools removed (`""` for one without a name).
    pub removed: Vec<String>,
}

/// Remove from a `tools/list` result every tool not in `allowed`. The
/// page's other fields (`nextCursor` among them) are kept, so a page may
/// come back empty with a cursor.
pub(super) fn filter_tools(result: &mut Value, allowed: &[String]) -> FilteredTools {
    let mut filtered = FilteredTools::default();
    let Some(tools) = result.get_mut("tools").and_then(Value::as_array_mut) else {
        return filtered;
    };
    tools.retain(|tool| {
        let name = tool.get("name").and_then(Value::as_str);
        match (name, tool.as_object()) {
            (Some(name), Some(definition)) if allowed.iter().any(|a| a == name) => {
                filtered.kept.push((name.to_string(), definition.clone()));
                true
            }
            _ => {
                filtered.removed.push(name.unwrap_or_default().to_string());
                false
            }
        }
    });
    filtered
}

/// Whether a result asks the client for input (an MRTR
/// `InputRequiredResult`), which the broker never relays.
pub(super) fn is_input_required(result: &Value) -> bool {
    result.get("resultType").and_then(Value::as_str) == Some("input_required")
}

#[cfg(test)]
mod tests;
