use crate::spec::AgentSpec;
use anyhow::Result;

pub struct ImageBuilder {}

impl ImageBuilder {
    pub fn new() -> Result<Self> {
        Ok(Self {})
    }

    pub async fn build(&self, spec: &AgentSpec, tag: &str, _no_cache: bool) -> Result<String> {
        tracing::info!(tag, "Building agent image");

        if crate::runtime::testing::mock_mode() {
            let image_id = uuid::Uuid::new_v4().to_string();
            tracing::info!("Mock build: tag={} id={}", tag, image_id);
            return Ok(image_id);
        }

        let store_path = crate::runtime::paths::dirs_for_store()?;
        let image_store = qontain_oci::ImageStore::new(&store_path)?;
        let rootfs_path = pull_base(&image_store, &spec.runtime.base).await?.rootfs;

        let image_id = uuid::Uuid::new_v4().to_string();

        tracing::info!(
            "Image built: tag={} id={} rootfs={}",
            tag,
            image_id,
            rootfs_path.display()
        );

        Ok(image_id)
    }
}

/// Pull an agent's base image, saying so on stderr when the registry was
/// unreachable and the cached copy is used instead.
pub async fn pull_base(
    store: &qontain_oci::ImageStore,
    image: &str,
) -> Result<qontain_oci::PulledImage> {
    let pulled = store.pull_image(image).await?;
    if let qontain_oci::PullOutcome::CachedFallback { reason } = &pulled.outcome {
        eprintln!("warning: {reason}; using the cached {image}");
    }
    Ok(pulled)
}

/// The local agent image store, `~/.qontain/agent-images`.
pub fn agent_image_store() -> Result<qontain_oci::AgentImageStore> {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    qontain_oci::AgentImageStore::new(&std::path::PathBuf::from(home).join(".qontain/agent-images"))
}
