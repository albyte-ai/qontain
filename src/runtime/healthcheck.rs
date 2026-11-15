//! Deciding when an agent is ready to serve the agents that depend on it.

use crate::spec::compose::AgentService;
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::time::Duration;

/// How long to wait for a depended-upon agent's port to accept connections
/// when it declares no explicit healthcheck.
pub const DEFAULT_READY_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_PORT_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Agents publish their ports here, so it is where readiness is checked.
const PUBLISHED_HOST: &str = "127.0.0.1";

/// Wait until a TCP port accepts connections, polling every `interval`,
/// or time out.
pub async fn wait_for_port(
    host: &str,
    port: u16,
    timeout: Duration,
    interval: Duration,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if tokio::net::TcpStream::connect((host, port)).await.is_ok() {
            tracing::info!(host, port, "Port is accepting connections");
            return Ok(());
        }
        if tokio::time::Instant::now() + interval > deadline {
            anyhow::bail!(
                "Readiness check timed out after {timeout:?} waiting for {host}:{port} to accept \
                 connections"
            );
        }
        tokio::time::sleep(interval).await;
    }
}

/// Poll `endpoint` every `interval` until it answers 2xx, giving up after
/// `start_period`. Each request may take `request_timeout`.
pub async fn wait_for_healthy(
    endpoint: &str,
    start_period: Duration,
    interval: Duration,
    request_timeout: Duration,
) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(request_timeout)
        .build()
        .context("cannot build the health check client")?;
    let deadline = tokio::time::Instant::now() + start_period;
    loop {
        if tokio::time::Instant::now() > deadline {
            anyhow::bail!("Health check timed out after {start_period:?} waiting for {endpoint}");
        }
        match client.get(endpoint).send().await {
            Ok(resp) if resp.status().is_success() => {
                tracing::info!(endpoint, "Health check passed");
                return Ok(());
            }
            Ok(resp) => {
                tracing::debug!(endpoint, status = %resp.status(), "Health check failed; retrying");
            }
            Err(e) => {
                tracing::debug!(endpoint, error = %e, "Health check got no answer; retrying");
            }
        }
        tokio::time::sleep(interval).await;
    }
}

/// Block until an agent is ready to serve its dependents.
///
/// - With an explicit healthcheck: poll the endpoint until healthy or
///   `start_period_secs` elapses (start fails on timeout).
/// - Without one, if any agent depends on this one and it declares
///   ports: wait for the first host port to accept TCP connections.
pub async fn wait_ready(
    name: &str,
    service: &AgentService,
    depended_upon: &HashSet<&str>,
) -> Result<()> {
    if let Some(hc) = &service.healthcheck {
        println!("  Waiting for {name} to become healthy ...");
        let endpoint = health_url(&hc.endpoint, first_host_port(service)?)?;
        return wait_for_healthy(
            &endpoint,
            Duration::from_secs(hc.start_period_secs),
            Duration::from_secs(hc.interval_secs),
            Duration::from_secs(hc.timeout_secs),
        )
        .await;
    }
    if !depended_upon.contains(name) {
        return Ok(());
    }
    let Some(port) = first_host_port(service)? else {
        return Ok(());
    };
    println!("  Waiting for {name} to accept connections on :{port} ...");
    wait_for_port(
        PUBLISHED_HOST,
        port,
        DEFAULT_READY_TIMEOUT,
        DEFAULT_PORT_POLL_INTERVAL,
    )
    .await
}

/// First declared host port of a service, if any.
pub fn first_host_port(service: &AgentService) -> Result<Option<u16>> {
    Ok(service
        .ports
        .first()
        .map(|p| crate::spec::agent::PortMapping::parse(p))
        .transpose()?
        .map(|p| p.host))
}

/// A healthcheck endpoint may be a full URL or a path on the agent's first
/// published port, which is where the host reaches it.
pub fn health_url(endpoint: &str, host_port: Option<u16>) -> Result<String> {
    if !endpoint.starts_with('/') {
        return Ok(endpoint.to_string());
    }
    let port = host_port.with_context(|| {
        format!("healthcheck endpoint {endpoint} is a path, but the agent publishes no port")
    })?;
    Ok(format!("http://{PUBLISHED_HOST}:{port}{endpoint}"))
}
