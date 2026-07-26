use crate::network::metering;
use crate::spec::Budget;
use crate::state::usage::UsageStore;
use anyhow::Result;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::RwLock;

/// Per-agent egress policy registered with the broker at agent start.
#[derive(Debug, Clone)]
pub struct AgentPolicy {
    pub agent_name: String,
    /// Source IPs attributed to this agent (container IP, plus loopback in
    /// single-agent dev mode).
    pub source_ips: Vec<String>,
    /// Hostnames the agent may reach. Subdomain matching follows the same
    /// dot-boundary rule as AgentFirewall ("anthropic.com" matches
    /// "api.anthropic.com" but never "evil-anthropic.com").
    pub allowed_hosts: Vec<String>,
    pub budget: Option<Budget>,
}

impl AgentPolicy {
    fn allows(&self, host: &str) -> bool {
        self.allowed_hosts
            .iter()
            .any(|allowed| allowed == host || host.ends_with(&format!(".{}", allowed)))
    }
}

/// The semantic egress gateway. Every outbound LLM/API call from every agent
/// transits this broker, which is what makes attribution, allowlisting,
/// token metering, and budget admission control possible at all.
///
/// Agents address it as `http://<broker>/egress/{host}/{path...}`; the broker
/// forwards to `https://{host}/{path...}` and relays the response. LLM SDKs
/// need no code changes — qontain injects e.g.
/// `ANTHROPIC_BASE_URL=http://<broker>/egress/api.anthropic.com`.
pub struct EgressBroker {
    policies: Arc<RwLock<HashMap<String, AgentPolicy>>>,
    usage: Arc<UsageStore>,
    client: reqwest::Client,
    upstream_scheme: &'static str,
}

#[derive(Clone)]
struct BrokerState {
    policies: Arc<RwLock<HashMap<String, AgentPolicy>>>,
    usage: Arc<UsageStore>,
    client: reqwest::Client,
    upstream_scheme: &'static str,
}

impl EgressBroker {
    pub fn new(usage: UsageStore) -> Self {
        Self {
            policies: Arc::new(RwLock::new(HashMap::new())),
            usage: Arc::new(usage),
            client: reqwest::Client::new(),
            upstream_scheme: "https",
        }
    }

    /// Test-only: forward upstream over plain HTTP so tests can stand in a
    /// local mock upstream. Production always uses TLS.
    pub fn new_insecure_for_tests(usage: UsageStore) -> Self {
        Self {
            policies: Arc::new(RwLock::new(HashMap::new())),
            usage: Arc::new(usage),
            client: reqwest::Client::new(),
            upstream_scheme: "http",
        }
    }

    /// Register (or replace) an agent's egress policy. Keyed by source IP.
    pub async fn register(&self, policy: AgentPolicy) {
        let mut policies = self.policies.write().await;
        for ip in &policy.source_ips {
            policies.insert(ip.clone(), policy.clone());
        }
    }

    pub async fn unregister(&self, agent_name: &str) {
        let mut policies = self.policies.write().await;
        policies.retain(|_, p| p.agent_name != agent_name);
    }

    /// Serve on the given address until the process exits. Returns the bound
    /// local address (useful when binding port 0 in tests).
    pub async fn bind(&self, addr: SocketAddr) -> Result<(SocketAddr, BoundBroker)> {
        let state = BrokerState {
            policies: self.policies.clone(),
            usage: self.usage.clone(),
            client: self.client.clone(),
            upstream_scheme: self.upstream_scheme,
        };

        let router = axum::Router::new()
            .route("/healthz", axum::routing::get(|| async { "ok" }))
            .route("/egress/{host}/{*path}", axum::routing::any(handle_egress))
            .with_state(state)
            .into_make_service_with_connect_info::<SocketAddr>();

        let listener = tokio::net::TcpListener::bind(addr).await?;
        let local = listener.local_addr()?;
        tracing::info!(%local, "Egress broker listening");

        Ok((local, BoundBroker { listener, router }))
    }
}

/// A broker bound to a socket, ready to serve. Split from `bind` so callers
/// can learn the port before the serve future is polled.
pub struct BoundBroker {
    listener: tokio::net::TcpListener,
    router: axum::extract::connect_info::IntoMakeServiceWithConnectInfo<axum::Router, SocketAddr>,
}

impl BoundBroker {
    pub async fn serve(self) -> Result<()> {
        axum::serve(self.listener, self.router).await?;
        Ok(())
    }
}

async fn handle_egress(
    State(state): State<BrokerState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path((host, path)): Path<(String, String)>,
    method: axum::http::Method,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let source_ip = peer.ip().to_string();

    // --- 1. Attribution: which agent is this? ---
    let policy = {
        let policies = state.policies.read().await;
        policies.get(&source_ip).cloned()
    };
    let Some(policy) = policy else {
        tracing::warn!(%source_ip, %host, "Egress denied: unknown source");
        return deny(
            StatusCode::FORBIDDEN,
            "unknown source: no agent registered for this address",
        );
    };
    let agent = policy.agent_name.clone();

    // --- 2. Allowlist: checked per-request against the hostname, so DNS
    // rotation can never silently break or bypass the policy. ---
    if !policy.allows(&host) {
        tracing::warn!(agent = %agent, %host, "Egress denied: host not in allowlist");
        return deny(
            StatusCode::FORBIDDEN,
            "destination host not in this agent's outbound allowlist",
        );
    }

    // --- 3. Budget admission control: the request is rejected BEFORE any
    // tokens are spent, not killed after the damage. ---
    if let Some(budget) = &policy.budget {
        match state.usage.get(&agent) {
            Ok(usage) => {
                let tokens_exhausted = budget
                    .max_tokens
                    .is_some_and(|max| usage.total_tokens() >= max);
                let cost_exhausted = budget.max_cost_usd.is_some_and(|max| usage.cost_usd >= max);
                if tokens_exhausted || cost_exhausted {
                    tracing::warn!(
                        agent = %agent,
                        tokens = usage.total_tokens(),
                        cost = usage.cost_usd,
                        "Egress denied: budget exhausted"
                    );
                    return deny(
                        StatusCode::TOO_MANY_REQUESTS,
                        "budget exhausted: request denied by admission control",
                    );
                }
            }
            Err(e) => {
                tracing::error!(agent = %agent, error = %e, "Usage store read failed");
                return deny(StatusCode::INTERNAL_SERVER_ERROR, "usage store unavailable");
            }
        }
    }

    // --- 4. Forward over TLS from the host side ---
    let url = format!("{}://{}/{}", state.upstream_scheme, host, path);
    let mut request = state.client.request(method, &url).body(body.to_vec());

    for (name, value) in headers.iter() {
        // Host is set by reqwest from the URL; hop-by-hop headers dropped.
        let n = name.as_str().to_ascii_lowercase();
        if n == "host" || n == "content-length" || n == "connection" {
            continue;
        }
        request = request.header(name, value);
    }

    let bytes_out = body.len() as u64;

    let response = match request.send().await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(agent = %agent, %url, error = %e, "Upstream request failed");
            return deny(StatusCode::BAD_GATEWAY, "upstream request failed");
        }
    };

    let status = response.status();
    let response_headers = response.headers().clone();
    let response_body = match response.bytes().await {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(agent = %agent, error = %e, "Failed to read upstream body");
            return deny(StatusCode::BAD_GATEWAY, "failed to read upstream response");
        }
    };

    // --- 5. Meter: parse token usage out of the response ---
    let metered = metering::extract_usage(&response_body).or_else(|| {
        std::str::from_utf8(&response_body)
            .ok()
            .and_then(metering::extract_usage_from_sse)
    });

    let (prompt, completion, cost) = metered
        .map(|m| (m.prompt_tokens, m.completion_tokens, m.cost_usd))
        .unwrap_or((0, 0, 0.0));

    if let Err(e) = state.usage.record(
        &agent,
        prompt,
        completion,
        cost,
        response_body.len() as u64,
        bytes_out,
    ) {
        tracing::error!(agent = %agent, error = %e, "Failed to record usage");
    }

    tracing::info!(
        agent = %agent,
        %host,
        status = %status,
        prompt_tokens = prompt,
        completion_tokens = completion,
        cost_usd = cost,
        "Egress request completed"
    );

    // --- 6. Relay the response back to the agent ---
    let mut builder = axum::http::Response::builder().status(status);
    for (name, value) in response_headers.iter() {
        let n = name.as_str().to_ascii_lowercase();
        if n == "transfer-encoding" || n == "connection" || n == "content-length" {
            continue;
        }
        builder = builder.header(name, value);
    }
    builder
        .body(axum::body::Body::from(response_body))
        .unwrap_or_else(|_| {
            axum::http::Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(axum::body::Body::from("response relay failed"))
                .unwrap()
        })
}

fn deny(status: StatusCode, message: &str) -> axum::http::Response<axum::body::Body> {
    axum::http::Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(format!(
            "{{\"error\":{{\"type\":\"qontain_egress_denied\",\"message\":\"{}\"}}}}",
            message
        )))
        .unwrap()
}
