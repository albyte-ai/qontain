//! JSON-RPC 2.0 messages as MCP uses them: one request, notification or
//! response per message, never a batch, ids that are strings or integers.

use serde_json::{Map, Value};

/// The only `jsonrpc` value.
pub(super) const VERSION: &str = "2.0";

/// Why a body is not one JSON-RPC message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Malformed {
    /// Not JSON at all (`-32700`).
    NotJson,
    /// JSON, but not one JSON-RPC message (`-32600`).
    NotJsonRpc,
}

/// What a message is.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Kind {
    Request { id: Value },
    Notification,
    Response { id: Value },
}

/// One parsed JSON-RPC message, kept whole so it can be rewritten.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Message {
    pub object: Map<String, Value>,
    pub kind: Kind,
}

impl Message {
    /// Parse one message from `body`.
    pub fn parse(body: &[u8]) -> Result<Self, Malformed> {
        let value: Value = serde_json::from_slice(body).map_err(|_| Malformed::NotJson)?;
        Self::from_value(value)
    }

    /// One message from parsed JSON.
    pub fn from_value(value: Value) -> Result<Self, Malformed> {
        let Value::Object(object) = value else {
            return Err(Malformed::NotJsonRpc);
        };
        if object.get("jsonrpc").and_then(Value::as_str) != Some(VERSION) {
            return Err(Malformed::NotJsonRpc);
        }
        let kind = match (object.get("method"), object.get("id")) {
            (Some(Value::String(m)), None) if !m.is_empty() => Kind::Notification,
            (Some(Value::String(m)), Some(id)) if !m.is_empty() && is_valid_id(id) => {
                Kind::Request { id: id.clone() }
            }
            (None, Some(id)) if is_response(&object, id) => Kind::Response { id: id.clone() },
            _ => return Err(Malformed::NotJsonRpc),
        };
        if object.get("params").is_some_and(|p| !p.is_object()) {
            return Err(Malformed::NotJsonRpc);
        }
        Ok(Self { object, kind })
    }

    /// The method of a request or notification.
    pub fn method(&self) -> Option<&str> {
        self.object.get("method").and_then(Value::as_str)
    }

    /// The id of a request or response.
    pub fn id(&self) -> Option<&Value> {
        match &self.kind {
            Kind::Request { id } | Kind::Response { id } => Some(id),
            Kind::Notification => None,
        }
    }

    pub fn params(&self) -> Option<&Map<String, Value>> {
        self.object.get("params").and_then(Value::as_object)
    }

    pub fn params_mut(&mut self) -> Option<&mut Map<String, Value>> {
        self.object.get_mut("params").and_then(Value::as_object_mut)
    }

    /// `params.name`, else `params.uri`: what `tools/call`, `prompts/get`
    /// and `resources/read` act on.
    pub fn name(&self) -> Option<&str> {
        let params = self.params()?;
        params
            .get("name")
            .or_else(|| params.get("uri"))
            .and_then(Value::as_str)
    }

    /// A response's `result`.
    pub fn result(&self) -> Option<&Value> {
        self.object.get("result")
    }

    pub fn result_mut(&mut self) -> Option<&mut Value> {
        self.object.get_mut("result")
    }

    /// The message as JSON text.
    pub fn to_json(&self) -> String {
        Value::Object(self.object.clone()).to_string()
    }
}

/// Exactly one of `result` and `error`, to a valid id; an error may answer
/// a request whose id could not be read (null).
fn is_response(object: &Map<String, Value>, id: &Value) -> bool {
    match (object.contains_key("result"), object.contains_key("error")) {
        (true, false) => is_valid_id(id),
        (false, true) => is_valid_id(id) || id.is_null(),
        _ => false,
    }
}

/// MCP ids are strings or integers, never null or fractional.
fn is_valid_id(id: &Value) -> bool {
    match id {
        Value::String(_) => true,
        Value::Number(n) => n.is_i64() || n.is_u64(),
        _ => false,
    }
}

/// A JSON-RPC error response to `id` (null when the request's id is not
/// known).
pub(super) fn error_response(id: Option<&Value>, code: i64, message: &str, data: Value) -> Value {
    serde_json::json!({
        "jsonrpc": VERSION,
        "id": id.cloned().unwrap_or(Value::Null),
        "error": {"code": code, "message": message, "data": data},
    })
}

fn envelope() -> Map<String, Value> {
    let mut object = Map::new();
    object.insert("jsonrpc".into(), VERSION.into());
    object
}

/// An error response the broker sends a server, answering its request
/// `id`.
pub(super) fn error(id: &Value, code: i64, message: &str) -> Message {
    let mut object = envelope();
    object.insert("id".into(), id.clone());
    object.insert(
        "error".into(),
        serde_json::json!({"code": code, "message": message}),
    );
    Message {
        object,
        kind: Kind::Response { id: id.clone() },
    }
}

/// A request the broker sends on its own behalf.
pub(super) fn request(id: &str, method: &str, params: Map<String, Value>) -> Message {
    let mut object = envelope();
    object.insert("id".into(), id.into());
    object.insert("method".into(), method.into());
    object.insert("params".into(), params.into());
    Message {
        object,
        kind: Kind::Request { id: id.into() },
    }
}

/// A notification the broker sends on its own behalf.
pub(super) fn notification(method: &str, params: Map<String, Value>) -> Message {
    let mut object = envelope();
    object.insert("method".into(), method.into());
    object.insert("params".into(), params.into());
    Message {
        object,
        kind: Kind::Notification,
    }
}

#[cfg(test)]
mod tests;
