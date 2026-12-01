//! A stdio MCP server qontain launched, spoken to as the MCP stdio
//! transport defines it: one JSON-RPC message per line on the server's
//! stdin and stdout. It sits behind the same route and checks as a server
//! at a URL: the broker hands it each request it would POST and gets back
//! the answer an HTTP server would have given.
//!
//! The pipe is shared by every request to the server, so each request is
//! sent under an id of the connection's own and answered under the id it
//! came with: neither the agent's ids nor the broker's can collide on it.
//! What the server sends unasked is not relayed. Its requests (sampling,
//! elicitation, roots) are refused as the broker refuses them from any
//! server, and its notifications are logged.

use super::super::{DEFAULT_MAX_BODY_BYTES, EgressBroker, UPSTREAM_READ_TIMEOUT};
use super::JSON_CONTENT_TYPE;
use super::jsonrpc::{self, Kind, Message};
use super::refusal::Reason;
use super::upstream::SendError;
use crate::state::events::{EventKind, Outcome};
use axum::http::{Method, StatusCode, header};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{oneshot, watch};

/// What ends each message on the pipe.
const DELIMITER: u8 = b'\n';
/// Why a request cannot be sent to a server whose pipe has closed.
const EXITED: &str = "the MCP server has exited";

type Writer = Box<dyn AsyncWrite + Send + Unpin>;

/// The pipes of one running stdio MCP server. Clones share them; the
/// server's stdout is read until the last clone is dropped.
#[derive(Clone)]
pub struct StdioConnection {
    shared: Arc<Shared>,
    _reader: Arc<ReaderTask>,
}

impl std::fmt::Debug for StdioConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StdioConnection")
            .field("principal", &self.shared.principal)
            .field("open", &self.is_open())
            .finish_non_exhaustive()
    }
}

/// Stops reading the server's stdout when the connection is dropped.
struct ReaderTask(tokio::task::JoinHandle<()>);

impl Drop for ReaderTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Shared {
    principal: String,
    stdin: tokio::sync::Mutex<Option<Writer>>,
    pending: Mutex<Pending>,
    next_id: AtomicU64,
    open: watch::Sender<bool>,
    /// How long a request waits for its answer.
    answer_timeout: std::time::Duration,
}

/// The requests waiting for an answer, by the id they were sent under.
/// Closed once stdout ends: a waiter added later would never be answered.
#[derive(Default)]
struct Pending {
    is_closed: bool,
    waiters: HashMap<u64, oneshot::Sender<Message>>,
}

impl StdioConnection {
    /// Speak MCP to a server over its `stdin` and `stdout`; `principal`
    /// names it in logs. Starts reading stdout at once, so it must be
    /// called within a tokio runtime.
    pub fn new(
        principal: &str,
        stdin: impl AsyncWrite + Send + Unpin + 'static,
        stdout: impl AsyncRead + Send + Unpin + 'static,
    ) -> Self {
        Self::with_answer_timeout(principal, stdin, stdout, UPSTREAM_READ_TIMEOUT)
    }

    /// [`Self::new`], with requests waiting `answer_timeout` for an answer
    /// instead of the broker's upstream read timeout.
    fn with_answer_timeout(
        principal: &str,
        stdin: impl AsyncWrite + Send + Unpin + 'static,
        stdout: impl AsyncRead + Send + Unpin + 'static,
        answer_timeout: std::time::Duration,
    ) -> Self {
        let shared = Arc::new(Shared {
            principal: principal.to_string(),
            stdin: tokio::sync::Mutex::new(Some(Box::new(stdin))),
            pending: Mutex::new(Pending::default()),
            next_id: AtomicU64::new(1),
            open: watch::channel(true).0,
            answer_timeout,
        });
        let reader = tokio::spawn(read_messages(shared.clone(), stdout));
        Self {
            shared,
            _reader: Arc::new(ReaderTask(reader)),
        }
    }

    /// Whether the server's stdout is still open.
    pub fn is_open(&self) -> bool {
        *self.shared.open.borrow()
    }

    /// Resolves once the server's stdout has ended: it exited, or closed
    /// it, and answers nothing more.
    pub async fn closed(&self) {
        let mut open = self.shared.open.subscribe();
        let _ = open.wait_for(|open| !open).await;
    }

    /// Close the server's stdin, which tells a stdio server to exit.
    pub async fn close_stdin(&self) {
        if let Some(mut stdin) = self.shared.stdin.lock().await.take() {
            let _ = stdin.shutdown().await;
        }
    }

    /// What an HTTP server would answer `body` with: `202` for a
    /// notification, `200` with the JSON-RPC response for a request, and
    /// `502` without a body if the server exits before it answers (or
    /// `504` if it does not answer in time). A legacy session's `DELETE`
    /// is `204`: a stdio server has no session to end.
    pub(super) async fn exchange(
        &self,
        method: &Method,
        body: &[u8],
    ) -> Result<reqwest::Response, SendError> {
        if method != Method::POST {
            return Ok(answer(StatusCode::NO_CONTENT, None));
        }
        let mut message = Message::parse(body).map_err(|_| {
            SendError::Failed("the broker sends a stdio server only JSON-RPC".into())
        })?;
        let Kind::Request { id } = message.kind.clone() else {
            self.write(&message).await?;
            return Ok(answer(StatusCode::ACCEPTED, None));
        };
        let (own_id, answered) = self.expect_answer()?;
        message.object.insert("id".into(), own_id.into());
        if let Err(e) = self.write(&message).await {
            self.forget(own_id);
            return Err(e);
        }
        let mut response = match tokio::time::timeout(self.shared.answer_timeout, answered).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) => return Ok(answer(StatusCode::BAD_GATEWAY, None)),
            Err(_) => {
                self.forget(own_id);
                return Ok(answer(StatusCode::GATEWAY_TIMEOUT, None));
            }
        };
        response.object.insert("id".into(), id);
        Ok(answer(StatusCode::OK, Some(response.to_json())))
    }

    /// A fresh id to send a request under, and where its answer arrives.
    fn expect_answer(&self) -> Result<(u64, oneshot::Receiver<Message>), SendError> {
        let mut pending = self.shared.lock_pending();
        if pending.is_closed {
            return Err(SendError::Failed(EXITED.into()));
        }
        let id = self.shared.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        pending.waiters.insert(id, tx);
        Ok((id, rx))
    }

    fn forget(&self, id: u64) {
        self.shared.lock_pending().waiters.remove(&id);
    }

    async fn write(&self, message: &Message) -> Result<(), SendError> {
        self.shared.write(message).await
    }
}

impl Shared {
    fn lock_pending(&self) -> std::sync::MutexGuard<'_, Pending> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Write one message as one line. A server whose stdin is gone has
    /// exited.
    async fn write(&self, message: &Message) -> Result<(), SendError> {
        let mut line = message.to_json().into_bytes();
        line.push(DELIMITER);
        let mut stdin = self.stdin.lock().await;
        let Some(pipe) = stdin.as_mut() else {
            return Err(SendError::Failed(EXITED.into()));
        };
        let written = match pipe.write_all(&line).await {
            Ok(()) => pipe.flush().await,
            Err(e) => Err(e),
        };
        if written.is_err() {
            return Err(SendError::Failed(EXITED.into()));
        }
        Ok(())
    }

    /// Hand one line of the server's stdout to whoever it is for.
    async fn dispatch(&self, line: &[u8]) {
        let message = match Message::parse(line) {
            Ok(message) => message,
            Err(_) => {
                tracing::warn!(server = %self.principal, "MCP server wrote a line that is not JSON-RPC; ignored");
                return;
            }
        };
        match &message.kind {
            Kind::Response { id } => self.answer(id.as_u64(), message),
            Kind::Request { id } => self.refuse(id, message.method().unwrap_or_default()).await,
            Kind::Notification => tracing::debug!(
                server = %self.principal, method = message.method().unwrap_or_default(),
                "MCP server notification, not relayed"
            ),
        }
    }

    fn answer(&self, id: Option<u64>, message: Message) {
        let waiter = id.and_then(|id| self.lock_pending().waiters.remove(&id));
        match waiter {
            Some(waiter) => drop(waiter.send(message)),
            None => tracing::warn!(
                server = %self.principal,
                "MCP server answered a request the broker is not waiting for; ignored"
            ),
        }
    }

    /// Answer a request the server sent with "method not found": the
    /// broker relays no server-initiated request.
    async fn refuse(&self, id: &Value, method: &str) {
        tracing::warn!(server = %self.principal, method, "MCP server request refused");
        let refusal = jsonrpc::error(
            id,
            Reason::MethodNotAllowed.code(),
            &format!("Method not found: the qontain broker does not relay {method}"),
        );
        let _ = self.write(&refusal).await;
    }

    /// The server answers nothing more: fail every waiting request.
    fn close(&self) {
        let mut pending = self.lock_pending();
        pending.is_closed = true;
        pending.waiters.clear();
        drop(pending);
        self.open.send_replace(false);
    }
}

/// Read the server's stdout until it ends. A line longer than any body the
/// broker takes ends it too: the broker fails closed on what it cannot
/// read whole.
async fn read_messages(shared: Arc<Shared>, stdout: impl AsyncRead + Unpin) {
    let mut reader = BufReader::new(stdout);
    loop {
        match read_line(&mut reader, DEFAULT_MAX_BODY_BYTES).await {
            Line::Message(line) => shared.dispatch(&line).await,
            Line::TooLong => {
                tracing::error!(
                    server = %shared.principal,
                    "MCP server wrote a message over {DEFAULT_MAX_BODY_BYTES} bytes; no longer reading it"
                );
                break;
            }
            Line::End => break,
        }
    }
    shared.close();
}

/// One line of a server's stdout.
#[derive(Debug, PartialEq, Eq)]
enum Line {
    /// A line, without its delimiter.
    Message(Vec<u8>),
    TooLong,
    /// The pipe ended or failed.
    End,
}

/// Read up to the next delimiter, holding at most `max` bytes. A last line
/// without a delimiter still counts.
async fn read_line(reader: &mut (impl AsyncBufReadExt + Unpin), max: usize) -> Line {
    let mut line = Vec::new();
    loop {
        let available = match reader.fill_buf().await {
            Ok([]) | Err(_) if line.is_empty() => return Line::End,
            Ok([]) | Err(_) => return Line::Message(line),
            Ok(available) => available,
        };
        let (taken, is_complete) = match available.iter().position(|b| *b == DELIMITER) {
            Some(end) => (end, true),
            None => (available.len(), false),
        };
        if line.len() + taken > max {
            return Line::TooLong;
        }
        line.extend_from_slice(&available[..taken]);
        reader.consume(taken + usize::from(is_complete));
        if is_complete {
            return Line::Message(line);
        }
    }
}

/// The answer an HTTP server would give: `status`, with a JSON body if
/// there is one.
fn answer(status: StatusCode, json: Option<String>) -> reqwest::Response {
    let is_json = json.is_some();
    let mut response = axum::http::Response::new(json.unwrap_or_default());
    *response.status_mut() = status;
    if is_json {
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static(JSON_CONTENT_TYPE),
        );
    }
    reqwest::Response::from(response)
}

impl EgressBroker {
    /// Report that the stdio MCP server `server` of `agent` exited (with
    /// `code`, when known) while its run was live: an `mcp_server_exited`
    /// event and an error log. It is not restarted; calls to it get a
    /// JSON-RPC error.
    pub fn report_mcp_server_exit(&self, agent: &str, server: &str, code: Option<i32>) {
        let principal = crate::spec::mcp::stdio::principal(agent, server);
        tracing::error!(
            agent, server, exit_code = ?code,
            "MCP server {principal} exited; it is not restarted, and calls to it fail"
        );
        self.state.log(
            EventKind::McpServerExited,
            Outcome::BackendFailed,
            agent,
            serde_json::json!({"server": server, "principal": principal, "exit_code": code}),
        );
    }
}

#[cfg(test)]
mod tests;
