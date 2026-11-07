//! Deciding when an agent is ready to serve the agents that depend on it.

use crate::spec::compose::AgentService;
use anyhow::Result;
use std::collections::HashSet;
use std::time::Duration;

/// How long to wait for a depended-upon agent's port to accept connections
/// when it declares no explicit healthcheck.
pub const DEFAULT_READY_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_PORT_POLL_INTERVAL: Duration = Duration::from_millis(500);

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
                "Readiness check timed out after {:?} waiting for {host}:{port} to accept \
                 connections",
                timeout
            );
        }
        tokio::time::sleep(interval).await;
    }
}

/// Poll `endpoint` every `interval_secs` until it answers 2xx, giving up
/// after `start_period_secs`. Each request may take `request_timeout_secs`
/// (the healthcheck's `timeout_secs`).
pub async fn wait_for_healthy(
    endpoint: &str,
    start_period_secs: u64,
    interval_secs: u64,
    request_timeout_secs: u64,
) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(request_timeout_secs))
        .build()
        .map_err(|e| anyhow::anyhow!("Failed to create HTTP client: {}", e))?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(start_period_secs);

    loop {
        if tokio::time::Instant::now() > deadline {
            anyhow::bail!(
                "Health check timed out after {}s waiting for {}",
                start_period_secs,
                endpoint
            );
        }

        match client.get(endpoint).send().await {
            Ok(resp) if resp.status().is_success() => {
                tracing::info!(endpoint, "Health check passed");
                return Ok(());
            }
            Ok(resp) => {
                tracing::debug!(
                    endpoint,
                    status = %resp.status(),
                    "Health check returned non-success, retrying"
                );
            }
            Err(_) => {
                tracing::debug!(endpoint, "Health check connection failed, retrying");
            }
        }

        tokio::time::sleep(Duration::from_secs(interval_secs)).await;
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
        wait_for_healthy(
            &endpoint,
            hc.start_period_secs,
            hc.interval_secs,
            hc.timeout_secs,
        )
        .await?;
    } else if depended_upon.contains(name)
        && let Some(port) = first_host_port(service)?
    {
        println!("  Waiting for {name} to accept connections on :{port} ...");
        wait_for_port(
            "127.0.0.1",
            port,
            DEFAULT_READY_TIMEOUT,
            DEFAULT_PORT_POLL_INTERVAL,
        )
        .await?;
    }
    Ok(())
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
    let port = host_port.ok_or_else(|| {
        anyhow::anyhow!(
            "healthcheck endpoint {endpoint} is a path, but the agent publishes no port"
        )
    })?;
    Ok(format!("http://127.0.0.1:{port}{endpoint}"))
}
