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

use super::{BrokerState, UNKNOWN_AGENT, auth, deny, egress, egress_host, next_req_id};
use crate::network::metrics::Surface;
use crate::network::provider::endpoints;
use crate::state::events::{EventKind, Outcome};
use axum::body::Body;
use axum::extract::{ConnectInfo, OriginalUri, Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, Response, StatusCode, Version, header};
use axum::middleware::Next;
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
pub(super) const DEFAULT_TUNNEL_IDLE: Duration = Duration::from_secs(300);
pub(super) const DEFAULT_TUNNEL_MAX: Duration = Duration::from_secs(3600);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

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
            return match as_origin_form(req) {
                Some(req) => next.run(req).await,
                None => super::deny(StatusCode::BAD_REQUEST, "invalid request target"),
            };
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
    if uri.scheme_str() != Some("http") {
        return false;
    }
    let Some(host) = uri.host() else {
        return false;
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| !state.destinations.permits(ip))
}

fn as_origin_form(req: Request) -> Option<Request> {
    let (mut parts, body) = req.into_parts();
    let origin = parts.uri.path_and_query().map_or("/", |pq| pq.as_str());
    parts.uri = origin.parse().ok()?;
    Some(Request::from_parts(parts, body))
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
    let [a, b, c, _] = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || a == 0
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 240)
}

fn public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return public_v4(v4);
    }
    let s = ip.segments();
    if s[0] == 0x2002 {
        return public_v4(Ipv4Addr::new(
            (s[1] >> 8) as u8,
            s[1] as u8,
            (s[2] >> 8) as u8,
            s[2] as u8,
        ));
    }
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || s[..6] == [0; 6]
        || (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xffc0) == 0xfec0
        || (s[0] == 0x64 && s[1] == 0xff9b)
        || (s[0] == 0x2001 && s[1] == 0x0db8))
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
    let source_ip = peer.ip().to_string();
    let req_id = next_req_id();
    let authority = req.uri().authority().map(|a| a.to_string());
    let raw = authority.clone().unwrap_or_default();

    if state.is_tripped() {
        state.metrics.denied(Surface::Tunnel);
        return deny(
            StatusCode::SERVICE_UNAVAILABLE,
            "broker circuit breaker tripped: egress halted",
        );
    }
    if !proxy_authorized(state.auth_token.as_deref(), req.headers()) {
        state.metrics.denied(Surface::Tunnel);
        return proxy_auth_required();
    }

    let refuse = |agent: &str, outcome: Outcome, reason: &str, status, message: &str| {
        tracing::warn!(%req_id, %agent, target = %raw, reason, "Tunnel denied");
        state.metrics.denied(Surface::Tunnel);
        state.log(
            EventKind::EgressDenied,
            outcome,
            agent,
            serde_json::json!({
                "req_id": req_id, "host": raw, "method": "CONNECT",
                "reason": reason, "source_ip": source_ip,
            }),
        );
        deny(status, message)
    };

    let Some(policy) = state.attribution.policy_for(&source_ip).await else {
        return refuse(
            UNKNOWN_AGENT,
            Outcome::DeniedUnknownSource,
            "unknown_source",
            StatusCode::FORBIDDEN,
            "unknown source: no agent registered for this address",
        );
    };
    let agent = policy.agent();
    let Some((host, port)) = authority.as_deref().and_then(parse_target) else {
        return refuse(
            agent,
            Outcome::DeniedInvalidHost,
            "invalid_host",
            StatusCode::BAD_REQUEST,
            "invalid CONNECT target: expected host:port",
        );
    };
    if state.replay.get().is_some() {
        return refuse(
            agent,
            Outcome::DeniedNotAllowed,
            "replay",
            StatusCode::FORBIDDEN,
            "tunnels are not available while replaying a recorded run",
        );
    }
    let with_port = format!("{host}:{port}");
    if !policy.allowlist.allows_connect(&host, port) {
        return if port != DEFAULT_TUNNEL_PORT
            && policy.allowlist.allows_connect(&host, DEFAULT_TUNNEL_PORT)
        {
            refuse(
                agent,
                Outcome::DeniedNotInAllowlist,
                "port_not_allowed",
                StatusCode::FORBIDDEN,
                &format!(
                    "only port {DEFAULT_TUNNEL_PORT} is tunnelled to {host}; list {with_port} in \
                     the agent's outbound allowlist to allow this port"
                ),
            )
        } else {
            refuse(
                agent,
                Outcome::DeniedNotInAllowlist,
                "not_in_allowlist",
                StatusCode::FORBIDDEN,
                "destination host not in this agent's outbound allowlist",
            )
        };
    }
    let budget = policy.policy.budget.as_ref();
    if let Some(provider) = endpoints::provider_of(&host) {
        let metered = budget.is_some_and(|b| b.limits_spend());
        if metered || policy.credential_for(&host).is_some() {
            return refuse(
                agent,
                if metered {
                    Outcome::DeniedBudget
                } else {
                    Outcome::DeniedNotAllowed
                },
                "provider_not_tunnelled",
                StatusCode::FORBIDDEN,
                &format!(
                    "{host} is a {provider} API host and this agent has a token or cost budget or \
                     a broker-held credential for it, which a tunnel would bypass; call it through \
                     the broker's base URL instead ($QONTAIN_EGRESS/{host}, as \
                     ANTHROPIC_BASE_URL and OPENAI_BASE_URL do) and keep it out of the proxy"
                ),
            );
        }
    }
    let limit = budget.map_or(DEFAULT_MAX_TUNNELS, |b| b.concurrency_limit());
    let Some(slot) = state.tunnels.acquire(agent, limit) else {
        return refuse(
            agent,
            Outcome::DeniedBudget,
            "concurrency_limit",
            StatusCode::TOO_MANY_REQUESTS,
            &format!(
                "too many open tunnels: this agent may have {limit} at once; retry when one closes"
            ),
        );
    };

    let failed = |end: &str, resolved: Option<IpAddr>, status, message: &str| {
        tracing::warn!(%req_id, %agent, %host, port, end, "Tunnel failed");
        state.metrics.upstream_error(Surface::Tunnel);
        state.log(
            EventKind::Tunnel,
            Outcome::BackendFailed,
            agent,
            serde_json::json!({
                "req_id": req_id, "host": host, "port": port,
                "resolved_ip": resolved.map(|ip| ip.to_string()),
                "bytes_up": 0, "bytes_down": 0, "duration_ms": 0,
                "end": end, "source_ip": source_ip,
            }),
        );
        deny(status, message)
    };

    let candidates = match resolve(&state, &host, port).await {
        Ok(addrs) => addrs,
        Err(_) => {
            return failed(
                "resolve_failed",
                None,
                StatusCode::BAD_GATEWAY,
                "could not resolve the destination host",
            );
        }
    };
    if candidates.is_empty() {
        return refuse(
            agent,
            Outcome::DeniedInvalidHost,
            "private_address",
            StatusCode::FORBIDDEN,
            &format!(
                "{host} resolves only to private, loopback, link-local or reserved addresses, \
                 which are never tunnelled"
            ),
        );
    }
    let Some((upstream, resolved)) = connect_first(&candidates).await else {
        return failed(
            "connect_failed",
            candidates.first().map(|a| a.ip()),
            StatusCode::BAD_GATEWAY,
            "could not connect to the destination",
        );
    };
    state.metrics.admitted(Surface::Tunnel);
    tracing::info!(%req_id, %agent, %host, port, %resolved, "Tunnel opened");

    let on_upgrade = hyper::upgrade::on(&mut req);
    let tunnel = Tunnel {
        state: state.clone(),
        agent: agent.to_string(),
        req_id: req_id.clone(),
        host: host.clone(),
        port,
        resolved,
        source_ip: source_ip.clone(),
        _slot: slot,
    };
    tokio::spawn(async move {
        match on_upgrade.await {
            Ok(upgraded) => {
                tunnel
                    .run(hyper_util::rt::TokioIo::new(upgraded), upstream)
                    .await
            }
            Err(e) => tracing::warn!(req_id = %tunnel.req_id, error = %e, "Tunnel upgrade failed"),
        }
    });
    Response::new(Body::empty())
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
    let (mut up_buf, mut down_buf) = (vec![0u8; 16 * 1024], vec![0u8; 16 * 1024]);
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
    if req.uri().scheme_str() != Some("http") {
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
        None | Some(80) => authority.host().to_string(),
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
mod tests {
    use super::*;

    #[test]
    fn connect_targets_need_a_valid_host_and_port() {
        assert_eq!(
            parse_target("PyPI.org.:443"),
            Some(("pypi.org".to_string(), 443))
        );
        assert_eq!(
            parse_target("10.1.2.3:8443"),
            Some(("10.1.2.3".to_string(), 8443))
        );
        for bad in [
            "pypi.org",
            "pypi.org:",
            "pypi.org:0",
            "pypi.org:65536",
            "pypi.org:x",
            ":443",
            "[::1]:443",
            "a/b:443",
            "user@pypi.org:443",
        ] {
            assert_eq!(parse_target(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn only_public_addresses_are_tunnelled() {
        for ok in [
            "1.1.1.1",
            "151.101.0.223",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_public(ok.parse().unwrap()), "{ok}");
        }
        for bad in [
            "127.0.0.1",
            "10.200.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "169.254.169.253",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "192.0.0.8",
            "198.18.0.1",
            "240.0.0.1",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::10.0.0.1",
            "fd00:ec2::254",
            "fe80::1",
            "ff02::1",
            "64:ff9b::a00:1",
            "2002:a00:1::1",
            "2001:db8::1",
        ] {
            assert!(!is_public(bad.parse().unwrap()), "{bad}");
        }
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, v.parse().unwrap());
        }
        h
    }

    #[test]
    fn the_token_comes_from_the_proxy_url_or_the_token_header() {
        use base64::Engine;
        let basic = |s: &str| {
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(s)
            )
        };
        let ok = |pairs: &[(&'static str, &str)]| proxy_authorized(Some("tok"), &headers(pairs));
        assert!(ok(&[("proxy-authorization", &basic("qontain:tok"))]));
        assert!(ok(&[("proxy-authorization", &basic("tok:"))]));
        assert!(ok(&[("proxy-authorization", "bearer tok")]));
        assert!(ok(&[(auth::TOKEN_HEADER, "tok")]));
        assert!(!ok(&[("proxy-authorization", &basic("tok:wrong"))]));
        assert!(!ok(&[("proxy-authorization", "Basic !!!")]));
        assert!(!ok(&[("proxy-authorization", "Digest tok")]));
        assert!(!ok(&[("authorization", "Bearer tok")]));
        assert!(!ok(&[]));
        assert!(proxy_authorized(None, &HeaderMap::new()));
    }
}
