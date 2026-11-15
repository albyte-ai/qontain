//! The broker client: brokered tool calls, wire messages to other agents,
//! and egress URLs.

use reqwest::header::CONTENT_TYPE;
use serde::Serialize;
use serde_json::Value;
use std::time::Duration;

pub const BROKER_ENV: &str = "QONTAIN_BROKER";
pub const TOKEN_ENV: &str = "QONTAIN_BROKER_TOKEN";
/// Carries the broker token, leaving `Authorization` to the agent's own
/// API keys.
pub const TOKEN_HEADER: &str = "x-qontain-token";
/// How long a request may take unless [`Broker::with_timeout`] says otherwise.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
/// The error `type` of a refusal by the broker's policy.
const DENIAL_TYPE: &str = "qontain_egress_denied";
const JSON: &str = "application/json";

/// Why the broker refused or could not complete a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenialKind {
    /// Missing or wrong QONTAIN_BROKER_TOKEN (401).
    Auth,
    /// Host, tool or channel not allowed for this agent (403).
    Policy,
    /// Replay mode has no more recorded responses (410).
    ReplayExhausted,
    /// Strict replay has no recorded response to this request, or only a
    /// truncated one (409).
    ReplayDivergence,
    /// Message fails the wire's JSON schema (422).
    Schema,
    /// Token, cost or tool-call budget used up (429).
    Budget,
    /// No backend registered for the tool on the host (501).
    ToolUnavailable,
    /// Tool backend or receiving agent failed (502).
    Upstream,
    /// Circuit breaker tripped (503).
    Unavailable,
    /// A broker denial with a status this SDK does not know.
    Other,
}

impl DenialKind {
    fn from_status(status: u16) -> Self {
        match status {
            401 => Self::Auth,
            403 => Self::Policy,
            409 => Self::ReplayDivergence,
            410 => Self::ReplayExhausted,
            422 => Self::Schema,
            429 => Self::Budget,
            501 => Self::ToolUnavailable,
            502 => Self::Upstream,
            503 => Self::Unavailable,
            _ => Self::Other,
        }
    }
}

/// Why a broker request failed.
#[derive(Debug)]
pub enum BrokerError {
    /// The broker's policy refused the request.
    Denied {
        kind: DenialKind,
        status: u16,
        message: String,
        detail: Option<Value>,
    },
    /// A non-policy error status, e.g. relayed from a tool backend.
    Status { status: u16, message: String },
    /// The request could not be sent or the reply not read.
    Transport(String),
    /// QONTAIN_BROKER is not set.
    NotConfigured,
}

impl std::fmt::Display for BrokerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied {
                kind,
                status,
                message,
                ..
            } => {
                write!(f, "broker denied ({kind:?}): {message} (HTTP {status})")
            }
            Self::Status { status, message } => write!(f, "{message} (HTTP {status})"),
            Self::Transport(e) => write!(f, "broker request failed: {e}"),
            Self::NotConfigured => write!(
                f,
                "{BROKER_ENV} is not set; is this agent running under qontain with a broker?"
            ),
        }
    }
}

impl std::error::Error for BrokerError {}

impl BrokerError {
    /// The denial kind, if the broker's policy refused the request.
    pub fn denial(&self) -> Option<DenialKind> {
        match self {
            Self::Denied { kind, .. } => Some(*kind),
            _ => None,
        }
    }
}

/// Client for the qontain egress broker an agent runs behind.
#[derive(Debug, Clone)]
pub struct Broker {
    url: String,
    token: Option<String>,
    client: reqwest::Client,
}

impl Broker {
    /// A client for the broker at `url`, sending `token` (if not empty) in
    /// [`TOKEN_HEADER`], with the [`DEFAULT_TIMEOUT`].
    pub fn new(url: &str, token: Option<String>) -> Self {
        Self::with_timeout(url, token, DEFAULT_TIMEOUT)
    }

    /// As [`Broker::new`], with each request limited to `timeout`.
    pub fn with_timeout(url: &str, token: Option<String>, timeout: Duration) -> Self {
        Self {
            url: url.trim_end_matches('/').to_string(),
            token: token.filter(|t| !t.is_empty()),
            client: reqwest::Client::builder()
                .timeout(timeout)
                .build()
                .unwrap_or_default(),
        }
    }

    /// The broker qontain set up for this agent: [`BROKER_ENV`] and
    /// [`TOKEN_ENV`].
    pub fn from_env() -> Result<Self, BrokerError> {
        let url = std::env::var(BROKER_ENV)
            .ok()
            .filter(|u| !u.is_empty())
            .ok_or(BrokerError::NotConfigured)?;
        Ok(Self::new(&url, std::env::var(TOKEN_ENV).ok()))
    }

    /// The broker's base URL, without a trailing slash.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// URL that reaches `https://{host}/{path}` through the broker.
    pub fn egress_url(&self, host: &str, path: &str) -> String {
        format!(
            "{}/egress/{}/{}",
            self.url,
            host,
            path.trim_start_matches('/')
        )
    }

    /// Invoke a host-side tool; counts against the agent's max_tool_calls.
    /// Pass `&()` for no arguments, which sends JSON `null`.
    pub async fn call_tool(&self, name: &str, args: &impl Serialize) -> Result<Value, BrokerError> {
        self.post(&format!("/tools/{}", encode(name)), args).await
    }

    /// Send a message on a declared wire; returns the receiving agent's reply.
    pub async fn send(
        &self,
        channel: &str,
        message: &impl Serialize,
    ) -> Result<Value, BrokerError> {
        self.post(&format!("/channels/{}", encode(channel)), message)
            .await
    }

    async fn post(&self, path: &str, payload: &impl Serialize) -> Result<Value, BrokerError> {
        let body =
            serde_json::to_vec(payload).map_err(|e| BrokerError::Transport(e.to_string()))?;
        let mut request = self
            .client
            .post(format!("{}{}", self.url, path))
            .header(CONTENT_TYPE, JSON)
            .body(body);
        if let Some(token) = &self.token {
            request = request.header(TOKEN_HEADER, token);
        }
        let response = request
            .send()
            .await
            .map_err(|e| BrokerError::Transport(e.to_string()))?;
        let status = response.status().as_u16();
        let bytes = response
            .bytes()
            .await
            .map_err(|e| BrokerError::Transport(e.to_string()))?;
        let body = decode(&bytes);
        if (200..300).contains(&status) {
            return Ok(body);
        }
        Err(error_for(status, body))
    }
}

fn encode(segment: &str) -> String {
    segment
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn decode(bytes: &[u8]) -> Value {
    if bytes.is_empty() {
        return Value::Null;
    }
    serde_json::from_slice(bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(bytes).into_owned()))
}

fn error_for(status: u16, body: Value) -> BrokerError {
    let error = body.get("error");
    let message = error
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| match &body {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        });
    if error.and_then(|e| e.get("type")).and_then(Value::as_str) == Some(DENIAL_TYPE) {
        return BrokerError::Denied {
            kind: DenialKind::from_status(status),
            status,
            message,
            detail: error.and_then(|e| e.get("detail")).cloned(),
        };
    }
    BrokerError::Status { status, message }
}
