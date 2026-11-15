//! Forward-proxy mode, for tools that know `HTTPS_PROXY` but not a base
//! URL (pip, npm, git, curl).
//!
//! `CONNECT host:port` opens a byte tunnel to an allowlisted host. The
//! broker sees only the TLS stream, so a tunnel is attributed, allowlisted,
//! capped and recorded, but not metered and never given a credential: a
//! known LLM provider host is not tunnelled for an agent with a token or
//! cost budget or a held credential for it. The destination is resolved
//! once, by the broker, and refused if it is not a public address; the
//! tunnel connects to exactly that address.
//!
//! An absolute-form plain-HTTP request (`GET http://host/path`) is handled
//! as `/egress/{host}/{path}`, so it is sent upstream over HTTPS and gets
//! every egress check, metering and credential.

use super::attribution::Registered;
use super::{
    BrokerState, PLAIN_SCHEME, UNKNOWN_AGENT, auth, deny, egress, egress_host, next_req_id,
};
use crate::network::metrics::Surface;
use crate::network::provider::endpoints;
use crate::state::events::{EventKind, Outcome};
use axum::body::Body;
use axum::extract::{ConnectInfo, OriginalUri, Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, Response, StatusCode, Version, header};
use axum::middleware::Next;
use ipnet::{Ipv4Net, Ipv6Net};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The only port tunnelled to a bare allowlist entry; other ports need an
/// explicit `host:port` entry.
pub(super) const DEFAULT_TUNNEL_PORT: u16 = 443;
/// Open tunnels per agent without a budget; with one,
/// `budget.max_concurrent_requests` applies.
pub(super) const DEFAULT_MAX_TUNNELS: u32 = 64;
/// How long a tunnel may carry nothing before it is closed.
pub(super) const DEFAULT_TUNNEL_IDLE: Duration = Duration::from_secs(300);
/// How long a tunnel may stay open at all.
pub(super) const DEFAULT_TUNNEL_MAX: Duration = Duration::from_secs(3600);
/// How long resolving or connecting to a tunnel destination may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The port of a plain-HTTP proxy request that means "the upstream's
/// default", which is HTTPS's once the request is sent over TLS.
const HTTP_PORT: u16 = 80;
/// The name a client may use for the broker's own address.
const LOCALHOST: &str = "localhost";
/// Bytes read at a time from each side of a tunnel.
const SPLICE_BUFFER_BYTES: usize = 16 * 1024;

/// Runs before routing: proxy requests never reach the broker's own routes.
pub(super) async fn intercept(
    State(state): State<Arc<BrokerState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response<Body> {
    // HTTP/2 requests always carry a scheme; only HTTP/1 has proxy forms.
    if req.version() >= Version::HTTP_2 {
        return next.run(req).await;
    }
    if req.method() == Method::CONNECT {
        return connect(state, peer, req).await;
    }
    if req.uri().scheme().is_some() {
        if addressed_to_broker(&state, req.uri()) {
            return next.run(as_origin_form(req)).await;
        }
        return absolute_form(state, peer, req).await;
    }
    next.run(req).await
}

/// A proxy-form request (`GET http://10.200.0.1:9000/healthz`) whose target
/// is an address egress may not reach is meant for the broker itself: a
/// client honouring `HTTP_PROXY` but not `NO_PROXY` (busybox wget) sends
/// its requests to the broker this way. It is served as the origin-form
/// request it stands for.
fn addressed_to_broker(state: &BrokerState, uri: &axum::http::Uri) -> bool {
    if uri.scheme_str() != Some(PLAIN_SCHEME) {
        return false;
    }
    let Some(host) = uri.host() else {
        return false;
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case(LOCALHOST)
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| !state.destinations.permits(ip))
}

/// The request with its target reduced to path and query.
fn as_origin_form(req: Request) -> Request {
    let (mut parts, body) = req.into_parts();
    let path_and_query = parts.uri.path_and_query().map_or("", |pq| pq.as_str());
    // `http://host?x=1` has a query but no path; its origin form is `/?x=1`.
    let origin = match path_and_query.strip_prefix('/') {
        Some(_) => path_and_query.to_string(),
        None => format!("/{path_and_query}"),
    };
    parts.uri = origin
        .parse()
        .expect("a valid URI's path and query after a slash is a valid origin form");
    Request::from_parts(parts, body)
}

/// `host:port` of a CONNECT request, normalized as egress hosts are. The
/// port is required (RFC 9110 §9.3.6); IPv6 literals are not accepted.
pub(super) fn parse_target(authority: &str) -> Option<(String, u16)> {
    let (_, port) = authority.rsplit_once(':')?;
    port.parse::<u16>().ok()?;
    let normalized = egress_host(authority)?;
    let (name, port) = normalized.rsplit_once(':')?;
    Some((name.to_string(), port.parse().ok()?))
}

/// IPv4 ranges that are not globally routable and that `Ipv4Addr`'s own
/// predicates do not cover (RFC 6890).
const RESERVED_V4: [Ipv4Net; 5] = [
    Ipv4Net::new_assert(Ipv4Addr::new(0, 0, 0, 0), 8),
    // Carrier-grade NAT.
    Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10),
    // IETF protocol assignments.
    Ipv4Net::new_assert(Ipv4Addr::new(192, 0, 0, 0), 24),
    // Benchmarking.
    Ipv4Net::new_assert(Ipv4Addr::new(198, 18, 0, 0), 15),
    // Reserved for future use, and broadcast.
    Ipv4Net::new_assert(Ipv4Addr::new(240, 0, 0, 0), 4),
];

/// IPv6 ranges that are not globally routable and that `Ipv6Addr`'s own
/// predicates do not cover.
const RESERVED_V6: [Ipv6Net; 6] = [
    // IPv4-compatible addresses, deprecated.
    Ipv6Net::new_assert(Ipv6Addr::UNSPECIFIED, 96),
    // Unique local.
    Ipv6Net::new_assert(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    // Link-local.
    Ipv6Net::new_assert(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    // Site-local, deprecated.
    Ipv6Net::new_assert(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0), 10),
    // NAT64, which reaches IPv4 addresses through a local translator.
    Ipv6Net::new_assert(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
    // Documentation.
    Ipv6Net::new_assert(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
];

/// 6to4 (RFC 3056): the IPv4 address in its bits 16 to 47 is where the
/// packets go.
const SIX_TO_FOUR: Ipv6Net = Ipv6Net::new_assert(Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16);

/// Whether a tunnel may connect to `ip`: only globally routable unicast
/// addresses. Private, loopback, link-local (instance metadata), CGNAT,
/// unique-local and reserved ranges, and the agent subnet within them, are
/// refused, so a name resolving there cannot reach the host's network.
pub(super) fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => public_v6(v6),
    }
}

fn public_v4(ip: Ipv4Addr) -> bool {
    !(ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_documentation()
        || RESERVED_V4.iter().any(|net| net.contains(&ip)))
}

fn public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return public_v4(v4);
    }
    if SIX_TO_FOUR.contains(&ip) {
        let [_, _, a, b, c, d, ..] = ip.octets();
        return public_v4(Ipv4Addr::new(a, b, c, d));
    }
    !(ip.is_loopback() || ip.is_multicast() || RESERVED_V6.iter().any(|net| net.contains(&ip)))
}

/// Whether a proxy request carries the broker token: in `X-Qontain-Token`,
/// or in `Proxy-Authorization` as Bearer or as Basic, where the password
/// (or a lone user name) is the token. Basic is what
/// `HTTPS_PROXY=http://user:token@host:port` makes clients send.
pub(super) fn proxy_authorized(expected: Option<&str>, headers: &HeaderMap) -> bool {
    let Some(expected) = expected else {
        return true;
    };
    let value = |name| {
        headers
            .get(name)
            .and_then(|v: &HeaderValue| v.to_str().ok())
    };
    value(auth::TOKEN_HEADER).is_some_and(|t| auth::tokens_match(t.trim(), expected))
        || value(header::PROXY_AUTHORIZATION.as_str())
            .and_then(proxy_credential)
            .is_some_and(|t| auth::tokens_match(&t, expected))
}

fn proxy_credential(value: &str) -> Option<String> {
    use base64::Engine;
    let (scheme, credential) = value.trim().split_once(' ')?;
    let credential = credential.trim();
    if scheme.eq_ignore_ascii_case("bearer") {
        return Some(credential.to_string());
    }
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(credential)
        .ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let (user, password) = decoded.split_once(':')?;
    Some(if password.is_empty() { user } else { password }.to_string())
}

fn proxy_auth_required() -> Response<Body> {
    let mut response = deny(
        StatusCode::PROXY_AUTHENTICATION_REQUIRED,
        "missing or invalid broker token (put it in the proxy URL: http://qontain:<token>@<broker>)",
    );
    response.headers_mut().insert(
        header::PROXY_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"qontain\""),
    );
    response
}

async fn connect(state: Arc<BrokerState>, peer: SocketAddr, mut req: Request) -> Response<Body> {
    let tunnel = TunnelRequest {
        state: &state,
        req_id: next_req_id(),
        source_ip: peer.ip().to_string(),
        authority: req.uri().authority().map(|a| a.to_string()),
    };
    tunnel
        .open(&mut req)
        .await
        .unwrap_or_else(|refused| *refused)
}

/// A refusal, already counted and recorded, to return to the agent;
/// boxed, as a response is too large to return by value in a `Result`.
type Refused = Box<Response<Body>>;

/// One CONNECT request on its way through the broker's checks.
struct TunnelRequest<'a> {
    state: &'a Arc<BrokerState>,
    req_id: String,
    source_ip: String,
    /// `host:port` as the client wrote it, if the request had one.
    authority: Option<String>,
}

/// Where an admitted tunnel goes, and for whom.
#[derive(Clone, Copy)]
struct Destination<'a> {
    agent: &'a str,
    host: &'a str,
    port: u16,
}

impl TunnelRequest<'_> {
    async fn open(&self, req: &mut Request) -> Result<Response<Body>, Refused> {
        self.authenticate(req.headers())?;
        let policy = self.attribute().await?;
        let agent = policy.agent();
        let (host, port) = self.target(agent)?;
        self.check_policy(&policy, &host, port)?;
        let budget = policy.policy.budget.as_ref();
        let limit = budget.map_or(DEFAULT_MAX_TUNNELS, |b| b.concurrency_limit());
        let Some(slot) = self.state.tunnels.acquire(agent, limit) else {
            return Err(self.refuse(
                agent,
                Outcome::DeniedBudget,
                "concurrency_limit",
                StatusCode::TOO_MANY_REQUESTS,
                &format!(
                    "too many open tunnels: this agent may have {limit} at once; retry when one closes"
                ),
            ));
        };
        let destination = Destination {
            agent,
            host: &host,
            port,
        };
        let (upstream, resolved) = self.dial(destination).await?;
        self.state.metrics.admitted(Surface::Tunnel);
        tracing::info!(req_id = %self.req_id, %agent, %host, port, %resolved, "Tunnel opened");
        let on_upgrade = hyper::upgrade::on(req);
        let tunnel = Tunnel {
            state: self.state.clone(),
            agent: agent.to_string(),
            req_id: self.req_id.clone(),
            host: host.clone(),
            port,
            resolved,
            source_ip: self.source_ip.clone(),
            _slot: slot,
        };
        tokio::spawn(async move {
            match on_upgrade.await {
                Ok(upgraded) => {
                    tunnel
                        .run(hyper_util::rt::TokioIo::new(upgraded), upstream)
                        .await
                }
                Err(e) => {
                    tracing::warn!(req_id = %tunnel.req_id, error = %e, "Tunnel upgrade failed")
                }
            }
        });
        Ok(Response::new(Body::empty()))
    }

    /// Refuse the tunnel: counted, logged, and recorded as an
    /// `egress_denied` event that names `reason`.
    fn refuse(
        &self,
        agent: &str,
        outcome: Outcome,
        reason: &str,
        status: StatusCode,
        message: &str,
    ) -> Refused {
        let req_id = &self.req_id;
        let target = self.authority.as_deref().unwrap_or_default();
        tracing::warn!(%req_id, %agent, %target, reason, "Tunnel denied");
        self.state.metrics.denied(Surface::Tunnel);
        self.state.log(
            EventKind::EgressDenied,
            outcome,
            agent,
            serde_json::json!({
                "req_id": req_id, "host": target, "method": Method::CONNECT.as_str(),
                "reason": reason, "source_ip": self.source_ip,
            }),
        );
        Box::new(deny(status, message))
    }

    /// Fail an admitted tunnel whose destination could not be reached,
    /// recorded as a `tunnel` event that carried nothing.
    fn failed(
        &self,
        destination: Destination,
        end: &str,
        resolved: Option<IpAddr>,
        message: &str,
    ) -> Refused {
        let Destination { agent, host, port } = destination;
        tracing::warn!(req_id = %self.req_id, %agent, %host, port, end, "Tunnel failed");
        self.state.metrics.upstream_error(Surface::Tunnel);
        self.state.log(
            EventKind::Tunnel,
            Outcome::BackendFailed,
            agent,
            serde_json::json!({
                "req_id": self.req_id, "host": host, "port": port,
                "resolved_ip": resolved.map(|ip| ip.to_string()),
                "bytes_up": 0, "bytes_down": 0, "duration_ms": 0,
                "end": end, "source_ip": self.source_ip,
            }),
        );
        Box::new(deny(StatusCode::BAD_GATEWAY, message))
    }

    /// Let the request past the breaker, the recorder and the broker token,
    /// which come before attribution and so record nothing.
    fn authenticate(&self, headers: &HeaderMap) -> Result<(), Refused> {
        let refused = if self.state.is_tripped() {
            deny(
                StatusCode::SERVICE_UNAVAILABLE,
                "broker circuit breaker tripped: egress halted",
            )
        } else if let Some(refused) = self.state.recorder_unavailable() {
            refused
        } else if !proxy_authorized(self.state.auth_token.as_deref(), headers) {
            proxy_auth_required()
        } else {
            return Ok(());
        };
        self.state.metrics.denied(Surface::Tunnel);
        Err(Box::new(refused))
    }

    async fn attribute(&self) -> Result<Arc<Registered>, Refused> {
        self.state
            .attribution
            .policy_for(&self.source_ip)
            .await
            .ok_or_else(|| {
                self.refuse(
                    UNKNOWN_AGENT,
                    Outcome::DeniedUnknownSource,
                    "unknown_source",
                    StatusCode::FORBIDDEN,
                    "unknown source: no agent registered for this address",
                )
            })
    }

    /// The normalized host and port the tunnel is for.
    fn target(&self, agent: &str) -> Result<(String, u16), Refused> {
        self.authority
            .as_deref()
            .and_then(parse_target)
            .ok_or_else(|| {
                self.refuse(
                    agent,
                    Outcome::DeniedInvalidHost,
                    "invalid_host",
                    StatusCode::BAD_REQUEST,
                    "invalid CONNECT target: expected host:port",
                )
            })
    }

    /// Refuse a tunnel the agent's policy does not allow: none while
    /// replaying, only to an allowlisted host and port, and never to a
    /// provider host the broker has to meter or hold the credential for.
    fn check_policy(&self, policy: &Registered, host: &str, port: u16) -> Result<(), Refused> {
        let agent = policy.agent();
        if self.state.replay.get().is_some() {
            return Err(self.refuse(
                agent,
                Outcome::DeniedNotAllowed,
                "replay",
                StatusCode::FORBIDDEN,
                "tunnels are not available while replaying a recorded run",
            ));
        }
        if !policy.allowlist.allows_connect(host, port) {
            return Err(self.not_allowlisted(policy, host, port));
        }
        let Some(provider) = endpoints::provider_of(host) else {
            return Ok(());
        };
        let metered = policy
            .policy
            .budget
            .as_ref()
            .is_some_and(|b| b.limits_spend());
        if !metered && policy.credential_for(host).is_none() {
            return Ok(());
        }
        let outcome = if metered {
            Outcome::DeniedBudget
        } else {
            Outcome::DeniedNotAllowed
        };
        Err(self.refuse(
            agent,
            outcome,
            "provider_not_tunnelled",
            StatusCode::FORBIDDEN,
            &format!(
                "{host} is a {provider} API host and this agent has a token or cost budget or \
                 a broker-held credential for it, which a tunnel would bypass; call it through \
                 the broker's base URL instead ($QONTAIN_EGRESS/{host}, as \
                 ANTHROPIC_BASE_URL and OPENAI_BASE_URL do) and keep it out of the proxy"
            ),
        ))
    }

    /// The refusal of a host or port the allowlist does not cover, saying
    /// so when only the port is missing.
    fn not_allowlisted(&self, policy: &Registered, host: &str, port: u16) -> Refused {
        let agent = policy.agent();
        if port != DEFAULT_TUNNEL_PORT && policy.allowlist.allows_connect(host, DEFAULT_TUNNEL_PORT)
        {
            return self.refuse(
                agent,
                Outcome::DeniedNotInAllowlist,
                "port_not_allowed",
                StatusCode::FORBIDDEN,
                &format!(
                    "only port {DEFAULT_TUNNEL_PORT} is tunnelled to {host}; list {host}:{port} in \
                     the agent's outbound allowlist to allow this port"
                ),
            );
        }
        self.refuse(
            agent,
            Outcome::DeniedNotInAllowlist,
            "not_in_allowlist",
            StatusCode::FORBIDDEN,
            "destination host not in this agent's outbound allowlist",
        )
    }

    /// Resolve the destination once and connect to a public address of it.
    async fn dial(
        &self,
        destination: Destination<'_>,
    ) -> Result<(tokio::net::TcpStream, IpAddr), Refused> {
        let Destination { agent, host, port } = destination;
        let Ok(candidates) = resolve(self.state, host, port).await else {
            return Err(self.failed(
                destination,
                "resolve_failed",
                None,
                "could not resolve the destination host",
            ));
        };
        if candidates.is_empty() {
            return Err(self.refuse(
                agent,
                Outcome::DeniedInvalidHost,
                "private_address",
                StatusCode::FORBIDDEN,
                &format!(
                    "{host} resolves only to private, loopback, link-local or reserved addresses, \
                     which are never tunnelled"
                ),
            ));
        }
        connect_first(&candidates).await.ok_or_else(|| {
            self.failed(
                destination,
                "connect_failed",
                candidates.first().map(|a| a.ip()),
                "could not connect to the destination",
            )
        })
    }
}

/// The addresses a tunnel to `host` may use, already filtered to public
/// ones. Test resolutions are used as given.
async fn resolve(state: &BrokerState, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    if let Some((_, addr)) = state.resolve_overrides.iter().find(|(h, _)| h == host) {
        return Ok(vec![SocketAddr::new(addr.ip(), port)]);
    }
    let addrs = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
    Ok(addrs
        .filter(|a| state.destinations.permits(a.ip()))
        .collect())
}

async fn connect_first(addrs: &[SocketAddr]) -> Option<(tokio::net::TcpStream, IpAddr)> {
    for addr in addrs {
        if let Ok(Ok(stream)) =
            tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addr)).await
        {
            return Some((stream, addr.ip()));
        }
    }
    None
}

/// One open tunnel; it records itself when it ends.
struct Tunnel {
    state: Arc<BrokerState>,
    agent: String,
    req_id: String,
    host: String,
    port: u16,
    resolved: IpAddr,
    source_ip: String,
    _slot: super::inflight::Slot,
}

impl Tunnel {
    async fn run<C>(self, client: C, upstream: tokio::net::TcpStream)
    where
        C: AsyncRead + AsyncWrite + Unpin,
    {
        let started = Instant::now();
        let state = &self.state;
        let spliced = splice(client, upstream, state.tunnel_idle, state.tunnel_max).await;
        if let Err(e) = state
            .usage
            .record(&self.agent, 0, 0, 0.0, spliced.down, spliced.up)
        {
            tracing::error!(req_id = %self.req_id, agent = %self.agent, error = %e, "Failed to record usage");
        }
        state.metrics.tunnel_bytes(spliced.up, spliced.down);
        let duration_ms = started.elapsed().as_millis() as u64;
        tracing::info!(
            req_id = %self.req_id, agent = %self.agent, host = %self.host, port = self.port,
            bytes_up = spliced.up, bytes_down = spliced.down, duration_ms, end = spliced.end,
            "Tunnel closed"
        );
        state.log(
            EventKind::Tunnel,
            Outcome::Ok,
            &self.agent,
            serde_json::json!({
                "req_id": self.req_id, "host": self.host, "port": self.port,
                "resolved_ip": self.resolved.to_string(),
                "bytes_up": spliced.up, "bytes_down": spliced.down,
                "duration_ms": duration_ms, "end": spliced.end, "source_ip": self.source_ip,
            }),
        );
    }
}

struct Spliced {
    up: u64,
    down: u64,
    end: &'static str,
}

/// Copy both ways until both sides have closed, nothing moved for `idle`,
/// or `max` has passed. One side closing is passed on as a half-close.
async fn splice<C>(
    client: C,
    upstream: tokio::net::TcpStream,
    idle: Duration,
    max: Duration,
) -> Spliced
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = upstream.into_split();
    let deadline = tokio::time::Instant::now() + max;
    let (mut up_buf, mut down_buf) = (
        vec![0u8; SPLICE_BUFFER_BYTES],
        vec![0u8; SPLICE_BUFFER_BYTES],
    );
    let (mut up, mut down) = (0u64, 0u64);
    let (mut client_open, mut upstream_open) = (true, true);
    let end = loop {
        if !client_open && !upstream_open {
            break "closed";
        }
        let idle_at = tokio::time::Instant::now() + idle;
        tokio::select! {
            read = client_read.read(&mut up_buf), if client_open => match read {
                Ok(n) if n > 0 => {
                    let write = upstream_write.write_all(&up_buf[..n]);
                    match tokio::time::timeout_at(idle_at.min(deadline), write).await {
                        Ok(Ok(())) => up += n as u64,
                        Ok(Err(_)) => break "error",
                        Err(_) => break "idle_timeout",
                    }
                }
                _ => {
                    client_open = false;
                    let _ = upstream_write.shutdown().await;
                }
            },
            read = upstream_read.read(&mut down_buf), if upstream_open => match read {
                Ok(n) if n > 0 => {
                    let write = client_write.write_all(&down_buf[..n]);
                    match tokio::time::timeout_at(idle_at.min(deadline), write).await {
                        Ok(Ok(())) => down += n as u64,
                        Ok(Err(_)) => break "error",
                        Err(_) => break "idle_timeout",
                    }
                }
                _ => {
                    upstream_open = false;
                    let _ = client_write.shutdown().await;
                }
            },
            _ = tokio::time::sleep_until(idle_at) => break "idle_timeout",
            _ = tokio::time::sleep_until(deadline) => break "max_duration",
        }
    };
    Spliced { up, down, end }
}

/// `GET http://host/path` through the proxy: the same as
/// `/egress/{host}/{path}`. Port 80 (or none) becomes the upstream's HTTPS
/// port; another port is kept.
async fn absolute_form(state: Arc<BrokerState>, peer: SocketAddr, req: Request) -> Response<Body> {
    if req.uri().scheme_str() != Some(PLAIN_SCHEME) {
        state.metrics.denied(Surface::Egress);
        return deny(
            StatusCode::BAD_REQUEST,
            "only http:// URLs are proxied as requests; https:// goes through CONNECT",
        );
    }
    if !proxy_authorized(state.auth_token.as_deref(), req.headers()) {
        state.metrics.denied(Surface::Egress);
        return proxy_auth_required();
    }
    let (parts, body) = req.into_parts();
    let Some(authority) = parts.uri.authority() else {
        state.metrics.denied(Surface::Egress);
        return deny(StatusCode::BAD_REQUEST, "invalid proxy request URL");
    };
    let host = match authority.port_u16() {
        None | Some(HTTP_PORT) => authority.host().to_string(),
        Some(port) => format!("{}:{port}", authority.host()),
    };
    let path = parts.uri.path().trim_start_matches('/').to_string();
    let Ok(body) = axum::body::to_bytes(body, state.max_body_bytes).await else {
        state.metrics.denied(Surface::Egress);
        return deny(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
    };
    let mut headers = parts.headers;
    headers.remove(header::PROXY_AUTHORIZATION);
    // Authenticated above; the egress handler drops this header upstream.
    if let Some(token) = state.auth_token.as_deref()
        && let Ok(value) = HeaderValue::from_str(token)
    {
        headers.insert(auth::TOKEN_HEADER, value);
    }
    egress::handle_egress(
        State(state),
        ConnectInfo(peer),
        Path((host, path)),
        OriginalUri(parts.uri),
        parts.method,
        headers,
        body,
    )
    .await
}

#[cfg(test)]
mod tests;
