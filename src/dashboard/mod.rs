//! Read-only local web dashboard: agents, usage against budgets, compose
//! runs with their circuit breaker, and the flight recorder.
//!
//! It only ever binds a loopback address and exposes no state-changing
//! endpoint, so it needs no authentication of its own. Remote viewing goes
//! through an SSH tunnel. Requests whose Host header is not a loopback name
//! are refused, which stops DNS-rebinding pages from reading it.

use crate::spec::{Budget, ComposeSpec};
use crate::state::events::{Event, EventLog};
use crate::state::usage::UsageStore;
use crate::state::{StateStore, supervisor};
use anyhow::{Result, bail};
use axum::extract::{Path, Query, Request};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

const INDEX_HTML: &str = include_str!("assets/index.html");
const APP_JS: &str = include_str!("assets/app.js");
const APP_CSS: &str = include_str!("assets/app.css");
const MARK_SVG: &str = include_str!("assets/mark.svg");
const DEFAULT_EVENT_LIMIT: usize = 200;
const MAX_EVENT_LIMIT: usize = 2000;
/// Most of an event log read per request; recorded bodies make lines long.
const MAX_EVENT_BYTES: u64 = 32 << 20;
const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; \
                   connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

#[derive(Debug, Serialize)]
pub struct Snapshot {
    pub generated_at_ms: u64,
    pub agents: Vec<AgentRow>,
    pub usage: Vec<UsageRow>,
    pub runs: Vec<RunRow>,
    pub recordings: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct AgentRow {
    pub id: String,
    pub name: String,
    pub image: String,
    pub isolation: String,
    pub running: bool,
    pub started_at: String,
    pub ports: Vec<(u16, u16)>,
}

#[derive(Debug, Serialize)]
pub struct UsageRow {
    pub agent: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cost_usd: f64,
    pub requests: u64,
    pub tool_calls: u64,
    pub budget: Option<Budget>,
}

#[derive(Debug, Serialize)]
pub struct RunRow {
    pub compose_file: String,
    pub pid: u32,
    pub running: bool,
    pub broker_port: Option<u16>,
    pub started_at: u64,
    /// `None` when the broker could not be asked (stopped, or auth refused).
    pub breaker_tripped: Option<bool>,
}

/// Collect everything the dashboard shows from qontain's state files.
pub async fn snapshot() -> Result<Snapshot> {
    let state = StateStore::new()?;
    let agents = state
        .list_agents()?
        .into_iter()
        .map(|a| AgentRow {
            // The recorded process itself, not a reused pid or a zombie.
            running: crate::runtime::process::ProcessIdentity::from_state(&a).is_alive(),
            id: a.id,
            name: a.name,
            image: a.image,
            isolation: a.isolation,
            started_at: a.started_at,
            ports: a.ports,
        })
        .collect();

    let supervisors = supervisor::list_all()?;
    let mut budgets: HashMap<String, Budget> = HashMap::new();
    let mut runs = Vec::new();
    for sup in supervisors {
        if let Ok(compose) = ComposeSpec::from_file(&sup.compose_file) {
            for (name, service) in compose.agents {
                if let Some(budget) = service.budget {
                    budgets.insert(name, budget);
                }
            }
        }
        let running = crate::state::signal_target(sup.pid)
            .is_some_and(|pid| nix::sys::signal::kill(pid, None).is_ok());
        let breaker_tripped = match (running && owned_by_current_user(sup.pid), sup.broker_port) {
            (true, Some(port)) => breaker_tripped(port).await,
            _ => None,
        };
        runs.push(RunRow {
            compose_file: sup.compose_file,
            pid: sup.pid,
            running,
            broker_port: sup.broker_port,
            started_at: sup.started_at,
            breaker_tripped,
        });
    }
    runs.sort_by_key(|r| std::cmp::Reverse(r.started_at));

    let mut usage: Vec<UsageRow> = UsageStore::new()?
        .all()?
        .into_iter()
        .map(|(agent, u)| UsageRow {
            budget: budgets.get(&agent).cloned(),
            agent,
            prompt_tokens: u.prompt_tokens,
            completion_tokens: u.completion_tokens,
            cost_usd: u.cost_usd,
            requests: u.requests,
            tool_calls: u.tool_calls,
        })
        .collect();
    usage.sort_by(|a, b| a.agent.cmp(&b.agent));

    Ok(Snapshot {
        generated_at_ms: now_ms(),
        agents,
        usage,
        runs,
        recordings: EventLog::list_runs().unwrap_or_default(),
    })
}

/// Whether `pid` runs as this user. A supervisor file names the port the
/// broker token is sent to, so it is only trusted for a live supervisor of
/// our own; another user's process on that port must not receive it.
fn owned_by_current_user(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(format!("/proc/{pid}"))
            .is_ok_and(|m| m.uid() == nix::unistd::geteuid().as_raw())
    }
    // kill(pid, 0) succeeds only for processes we may signal: our own (or
    // any, as root).
    #[cfg(not(target_os = "linux"))]
    {
        crate::state::signal_target(pid).is_some_and(|p| nix::sys::signal::kill(p, None).is_ok())
    }
}

/// Ask the broker on 127.0.0.1:`port` for its breaker state, sending
/// QONTAIN_BROKER_TOKEN when set, since the control endpoint is auth-gated.
async fn breaker_tripped(port: u16) -> Option<bool> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(2))
        .build()
        .ok()?;
    let mut request = client.get(format!("http://127.0.0.1:{port}/control/breaker"));
    if let Ok(token) = std::env::var("QONTAIN_BROKER_TOKEN")
        && !token.is_empty()
    {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    let body: serde_json::Value = response.json().await.ok()?;
    body.get("tripped").and_then(serde_json::Value::as_bool)
}

#[derive(serde::Deserialize)]
pub struct EventQuery {
    limit: Option<usize>,
}

/// The newest `limit` events of a recorded run, oldest first, without the
/// request and response bodies the recorder keeps for replay: those hold
/// prompts and model output, which the dashboard does not show.
pub fn recent_events(run_id: &str, limit: usize) -> Result<Vec<Event>> {
    EventLog::validate_run_id(run_id)?;
    let path = EventLog::events_dir()?.join(format!("{run_id}.jsonl"));
    if !path.exists() {
        bail!("No event log for run {run_id}");
    }
    let lines = crate::tail::last_lines(&path, limit.min(MAX_EVENT_LIMIT), MAX_EVENT_BYTES)?;
    Ok(lines
        .iter()
        .filter_map(|l| serde_json::from_str::<Event>(l).ok())
        .map(|mut event| {
            if let Some(detail) = event.detail.as_object_mut() {
                detail.retain(|key, _| !key.ends_with("_body"));
            }
            event
        })
        .collect())
}

pub fn router() -> axum::Router {
    use axum::routing::get;
    axum::Router::new()
        .route(
            "/",
            get(|| async { asset(INDEX_HTML, "text/html; charset=utf-8") }),
        )
        .route(
            "/app.js",
            get(|| async { asset(APP_JS, "text/javascript; charset=utf-8") }),
        )
        .route(
            "/app.css",
            get(|| async { asset(APP_CSS, "text/css; charset=utf-8") }),
        )
        .route(
            "/favicon.svg",
            get(|| async { asset(MARK_SVG, "image/svg+xml") }),
        )
        .route("/api/snapshot", get(api_snapshot))
        .route("/api/runs/{run_id}/events", get(api_events))
        .layer(axum::middleware::from_fn(guard))
}

fn asset(body: &'static str, content_type: &'static str) -> Response {
    ([(header::CONTENT_TYPE, content_type)], body).into_response()
}

async fn api_snapshot() -> Response {
    match snapshot().await {
        Ok(s) => axum::Json(s).into_response(),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

async fn api_events(Path(run_id): Path<String>, Query(query): Query<EventQuery>) -> Response {
    match recent_events(&run_id, query.limit.unwrap_or(DEFAULT_EVENT_LIMIT)) {
        Ok(events) => axum::Json(events).into_response(),
        Err(e) => error(StatusCode::NOT_FOUND, &e.to_string()),
    }
}

fn error(status: StatusCode, message: &str) -> Response {
    (status, axum::Json(serde_json::json!({ "error": message }))).into_response()
}

/// Refuse requests not addressed to a loopback host (DNS rebinding) and add
/// security headers to every response.
async fn guard(request: Request, next: Next) -> Response {
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default();
    if !is_loopback_host(host) {
        return error(
            StatusCode::FORBIDDEN,
            "dashboard only answers loopback hosts",
        );
    }
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// `localhost`, `127.x.y.z` or `[::1]`, with an optional port.
pub fn is_loopback_host(host: &str) -> bool {
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or_default()
    } else {
        host.rsplit_once(':').map_or(host, |(name, _)| name)
    };
    name.eq_ignore_ascii_case("localhost")
        || name.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Serve on `addr`, which must be a loopback address.
pub async fn serve(addr: SocketAddr) -> Result<()> {
    let listener = bind(addr).await?;
    println!("qontain dashboard on http://{}", listener.local_addr()?);
    axum::serve(listener, router()).await?;
    Ok(())
}

pub async fn bind(addr: SocketAddr) -> Result<tokio::net::TcpListener> {
    if !addr.ip().is_loopback() {
        bail!(
            "the dashboard has no authentication, so it only binds loopback addresses; \
             to view it from another machine use an SSH tunnel: ssh -L {port}:127.0.0.1:{port} <host>",
            port = addr.port()
        );
    }
    Ok(tokio::net::TcpListener::bind(addr).await?)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_our_own_processes_are_trusted_with_the_token() {
        assert!(super::owned_by_current_user(std::process::id()));
        assert!(!super::owned_by_current_user(0));
        assert!(!super::owned_by_current_user(u32::MAX));
        #[cfg(target_os = "linux")]
        if !nix::unistd::geteuid().is_root() {
            assert!(!super::owned_by_current_user(1), "init belongs to root");
        }
    }
}
