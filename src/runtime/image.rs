//! Agents' base images: pulling them into the OCI cache, and the local
//! store of agent images `qontain build` makes.

use crate::spec::AgentSpec;
use anyhow::Result;

/// Under `~/.qontain`: agent images built or pulled with qontain.
const AGENT_IMAGES_DIR: &str = "agent-images";

/// Makes sure an agent's base image is in the local cache.
pub struct ImageBuilder {}

impl ImageBuilder {
    pub fn new() -> Result<Self> {
        Ok(Self {})
    }

    /// Pull the spec's base image and return a fresh id for the build. In
    /// mock mode nothing is pulled.
    pub async fn build(&self, spec: &AgentSpec, tag: &str, _no_cache: bool) -> Result<String> {
        tracing::info!(tag, "Building agent image");
        let image_id = uuid::Uuid::new_v4().to_string();
        if crate::mode::mock_runtime() {
            tracing::info!(tag, id = %image_id, "Mock build");
            return Ok(image_id);
        }
        let store =
            qontain_oci::ImageStore::new(&crate::runtime::RuntimePaths::from_home()?.images())?;
        let rootfs = pull_base(&store, &spec.runtime.base).await?.rootfs;
        tracing::info!(tag, id = %image_id, rootfs = %rootfs.display(), "Image built");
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
    qontain_oci::AgentImageStore::new(&crate::state::paths::qontain_dir()?.join(AGENT_IMAGES_DIR))
}
