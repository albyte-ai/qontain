use anyhow::Result;
use std::time::Duration;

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
