use anyhow::Result;
use std::time::Duration;

/// Wait until a TCP port accepts connections, or time out.
/// Used as the default readiness probe for compose agents that declare
/// ports but no explicit healthcheck.
pub async fn wait_for_port(host: &str, port: u16, timeout_secs: u64) -> Result<()> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);

    loop {
        if tokio::time::Instant::now() > deadline {
            anyhow::bail!(
                "Readiness check timed out after {}s waiting for {}:{} to accept connections",
                timeout_secs,
                host,
                port
            );
        }

        if tokio::net::TcpStream::connect((host, port)).await.is_ok() {
            tracing::info!(host, port, "Port is accepting connections");
            return Ok(());
        }

        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

pub async fn wait_for_healthy(endpoint: &str, timeout_secs: u64, interval_secs: u64) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(interval_secs))
        .build()
        .map_err(|e| anyhow::anyhow!("Failed to create HTTP client: {}", e))?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);

    loop {
        if tokio::time::Instant::now() > deadline {
            anyhow::bail!(
                "Health check timed out after {}s waiting for {}",
                timeout_secs,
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
