//! The parts of the MCP transport the broker checks and rewrites: protocol
//! versions and eras, the headers that mirror a request's body, the client
//! capabilities and `_meta` keys it passes on, and the canonical form a
//! request is recorded and replayed by.

use super::jsonrpc::Message;
use super::refusal::{Reason, Refusal};
use axum::http::{HeaderMap, HeaderName, HeaderValue, header};
use serde_json::{Map, Value};

/// The stateless revision, without `initialize` or sessions.
pub(super) const MODERN_VERSION: &str = "2026-07-28";
/// The revisions with an `initialize` handshake and optional sessions.
pub(super) const LEGACY_VERSIONS: [&str; 2] = ["2025-06-18", "2025-11-25"];

pub(super) const PROTOCOL_VERSION_HEADER: &str = "mcp-protocol-version";
pub(super) const METHOD_HEADER: &str = "mcp-method";
pub(super) const NAME_HEADER: &str = "mcp-name";
pub(super) const SESSION_HEADER: &str = "mcp-session-id";
/// Followed by a tool parameter's header name.
const PARAM_HEADER_PREFIX: &str = "mcp-param-";
/// The schema keyword marking a tool parameter mirrored into a header.
const PARAM_HEADER_KEYWORD: &str = "x-mcp-header";

/// What a client accepts from a Streamable HTTP server.
const ACCEPT: &str = "application/json, text/event-stream";

/// The method that opens a legacy session.
pub(super) const INITIALIZE: &str = "initialize";

/// Where modern requests carry their protocol metadata.
const META: &str = "_meta";
const META_NAMESPACE: &str = "io.modelcontextprotocol/";
const META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
/// The `io.modelcontextprotocol/` keys passed on; others are dropped.
const META_RECOGNISED: [&str; 3] = [
    META_PROTOCOL_VERSION,
    "io.modelcontextprotocol/clientInfo",
    META_CLIENT_CAPABILITIES,
];

/// Client capabilities that let a server send requests to the client.
/// None is relayed: the broker refuses every server-initiated request.
const SERVER_REQUEST_CAPABILITIES: [&str; 3] = ["sampling", "elicitation", "roots"];
/// Server capabilities for methods the broker refuses.
const REFUSED_SERVER_CAPABILITIES: [&str; 3] = ["resources", "prompts", "completions"];

/// Which revision family a request belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Era {
    Modern,
    Legacy,
}

/// The protocol version a request is relayed with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Negotiated {
    pub version: String,
    pub era: Era,
}

fn era_of(version: &str) -> Option<Era> {
    if version == MODERN_VERSION {
        Some(Era::Modern)
    } else if LEGACY_VERSIONS.contains(&version) {
        Some(Era::Legacy)
    } else {
        None
    }
}

/// Every version the broker relays.
pub(super) fn supported_versions() -> Vec<&'static str> {
    let mut versions = LEGACY_VERSIONS.to_vec();
    versions.push(MODERN_VERSION);
    versions
}

fn header_text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).map(|v| v.to_str().unwrap_or_default())
}

fn unsupported(message: String) -> Refusal {
    Refusal::new(Reason::UnsupportedProtocolVersion, message)
        .with("supported", supported_versions())
}

fn mismatch(message: String) -> Refusal {
    Refusal::new(Reason::HeaderMismatch, message)
}

/// The version and era of a request or notification. `initialize` names
/// its version in `params.protocolVersion` and opens the legacy era; every
/// other message must name one the broker relays in `MCP-Protocol-Version`
/// (and, in the modern era, the same in `_meta`).
pub(super) fn negotiate(message: &Message, headers: &HeaderMap) -> Result<Negotiated, Refusal> {
    let header = header_text(headers, PROTOCOL_VERSION_HEADER);
    if message.method() == Some(INITIALIZE) {
        let Some(version) = message
            .params()
            .and_then(|p| p.get("protocolVersion"))
            .and_then(Value::as_str)
        else {
            return Err(unsupported(
                "initialize names no params.protocolVersion".into(),
            ));
        };
        if header.is_some_and(|h| h != version) {
            return Err(mismatch(format!(
                "header MCP-Protocol-Version does not match params.protocolVersion {version}"
            )));
        }
        if era_of(version) != Some(Era::Legacy) {
            return Err(unsupported(format!(
                "initialize with protocol version {version} is not supported"
            )));
        }
        return Ok(Negotiated {
            version: version.to_string(),
            era: Era::Legacy,
        });
    }
    let Some(version) = header else {
        return Err(unsupported(
            "the MCP-Protocol-Version header is required".into(),
        ));
    };
    let Some(era) = era_of(version) else {
        return Err(unsupported(format!(
            "protocol version {version:?} is not supported"
        )));
    };
    let meta_version = meta(message)
        .and_then(|m| m.get(META_PROTOCOL_VERSION))
        .and_then(Value::as_str);
    if era == Era::Modern && meta_version.is_some_and(|v| v != version) {
        return Err(mismatch(format!(
            "header MCP-Protocol-Version {version} does not match the body's {META_PROTOCOL_VERSION}"
        )));
    }
    Ok(Negotiated {
        version: version.to_string(),
        era,
    })
}

fn meta(message: &Message) -> Option<&Map<String, Value>> {
    message.params()?.get(META)?.as_object()
}

/// Refuse a request whose `Mcp-Method` or `Mcp-Name` header says something
/// its body does not. The broker decides on the body alone.
pub(super) fn check_headers(message: &Message, headers: &HeaderMap) -> Result<(), Refusal> {
    if let Some(method) = header_text(headers, METHOD_HEADER)
        && Some(method) != message.method()
    {
        return Err(mismatch(format!(
            "header Mcp-Method {method:?} does not match the body's method"
        )));
    }
    if let Some(name) = header_text(headers, NAME_HEADER)
        && Some(name) != message.name()
    {
        return Err(mismatch(format!(
            "header Mcp-Name {name:?} does not match the body's params.name or params.uri"
        )));
    }
    Ok(())
}

/// The headers mirroring a `tools/call`'s parameters, built from its
/// arguments: one `Mcp-Param-{name}` for each parameter whose schema
/// carries `x-mcp-header` (a header name, or `true` for the parameter's
/// own). An agent header that disagrees with the arguments, or names no
/// such parameter, is refused.
pub(super) fn param_headers(
    headers: &HeaderMap,
    input_schema: &Value,
    arguments: &Map<String, Value>,
) -> Result<Vec<(HeaderName, HeaderValue)>, Refusal> {
    let mut built = Vec::new();
    let properties = input_schema
        .get("properties")
        .and_then(Value::as_object)
        .into_iter()
        .flatten();
    for (property, schema) in properties {
        let suffix = match schema.get(PARAM_HEADER_KEYWORD) {
            Some(Value::String(name)) => name.as_str(),
            Some(Value::Bool(true)) => property.as_str(),
            _ => continue,
        };
        let Ok(name) = HeaderName::from_bytes(
            format!("{PARAM_HEADER_PREFIX}{}", suffix.to_ascii_lowercase()).as_bytes(),
        ) else {
            continue;
        };
        let value = arguments.get(property).map(|v| match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        });
        let sent = header_text(headers, name.as_str());
        if sent.is_some() && sent != value.as_deref() {
            return Err(mismatch(format!(
                "header {name} does not match argument {property}"
            )));
        }
        if let Some(value) = value.and_then(|v| HeaderValue::from_str(&v).ok()) {
            built.push((name, value));
        }
    }
    let unknown = headers.keys().find(|h| {
        h.as_str().starts_with(PARAM_HEADER_PREFIX) && !built.iter().any(|(n, _)| n == *h)
    });
    if let Some(header) = unknown {
        return Err(mismatch(format!(
            "header {header} mirrors no argument of this call"
        )));
    }
    Ok(built)
}

/// Rewrite a request for the server: no client capability that would let
/// the server send requests to the client, and no `io.modelcontextprotocol/`
/// metadata the broker does not recognise.
pub(super) fn rewrite_request(message: &mut Message) {
    let is_initialize = message.method() == Some(INITIALIZE);
    let Some(params) = message.params_mut() else {
        return;
    };
    if is_initialize && let Some(capabilities) = params.get_mut("capabilities") {
        remove_keys(capabilities, &SERVER_REQUEST_CAPABILITIES);
    }
    let Some(Value::Object(meta)) = params.get_mut(META) else {
        return;
    };
    meta.retain(|key, _| {
        !key.starts_with(META_NAMESPACE) || META_RECOGNISED.contains(&key.as_str())
    });
    if let Some(capabilities) = meta.get_mut(META_CLIENT_CAPABILITIES) {
        remove_keys(capabilities, &SERVER_REQUEST_CAPABILITIES);
    }
}

/// Remove from a server's `initialize` or `server/discover` result the
/// capabilities for methods the broker refuses, so the agent does not try
/// them.
pub(super) fn strip_server_capabilities(result: &mut Value) {
    if let Some(capabilities) = result.get_mut("capabilities") {
        remove_keys(capabilities, &REFUSED_SERVER_CAPABILITIES);
    }
}

/// Remove `keys` from an object; anything else is left alone.
fn remove_keys(value: &mut Value, keys: &[&str]) {
    if let Value::Object(map) = value {
        map.retain(|key, _| !keys.contains(&key.as_str()));
    }
}

/// The headers of the request sent to the server, built from the message
/// alone: no header the agent sent reaches the server, so neither its
/// credentials, nor `Origin` or `Referer`, nor the broker token do.
pub(super) fn upstream_headers(
    message: &Message,
    negotiated: &Negotiated,
    session: Option<&str>,
    params: Vec<(HeaderName, HeaderValue)>,
) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(super::JSON_CONTENT_TYPE),
    );
    headers.insert(header::ACCEPT, HeaderValue::from_static(ACCEPT));
    headers.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    );
    let mut set = |name: &'static str, value: &str| {
        if let Ok(value) = HeaderValue::from_str(value) {
            headers.insert(name, value);
        }
    };
    if message.method() != Some(INITIALIZE) {
        set(PROTOCOL_VERSION_HEADER, &negotiated.version);
    }
    if negotiated.era == Era::Modern {
        if let Some(method) = message.method() {
            set(METHOD_HEADER, method);
        }
        if let Some(name) = message.name() {
            set(NAME_HEADER, name);
        }
    }
    if let Some(session) = session {
        set(SESSION_HEADER, session);
    }
    headers.extend(params);
    headers
}

/// Whether a `Content-Type` names an event stream.
pub(super) fn is_event_stream(content_type: Option<&HeaderValue>) -> bool {
    content_type
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains(super::EVENT_STREAM))
}

/// SHA-256 of the request as replay matches it: without its `id`, which
/// changes on every run, and with `params._meta` reduced to the protocol
/// version, since client details and progress tokens do not change what
/// was asked.
pub(super) fn canonical_sha256(message: &Message) -> String {
    let mut object = message.object.clone();
    object.remove("id");
    if let Some(Value::Object(params)) = object.get_mut("params")
        && let Some(meta) = params.remove(META)
        && let Some(version) = meta.get(META_PROTOCOL_VERSION)
    {
        params.insert(
            META.into(),
            serde_json::json!({ META_PROTOCOL_VERSION: version }),
        );
    }
    crate::state::events::sha256_hex(canonical_json(&Value::Object(object)).as_bytes())
}

/// `value` as JSON text with every object's keys sorted, whatever order
/// the JSON library keeps them in.
pub(super) fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(key.clone()).to_string());
                out.push(':');
                write_canonical(&map[key], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        scalar => out.push_str(&scalar.to_string()),
    }
}

#[cfg(test)]
mod tests;
