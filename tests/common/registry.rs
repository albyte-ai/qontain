//! A one-image OCI registry on 127.0.0.1, for pulling base images without
//! the network. Include with `#[path = "common/registry.rs"] mod registry;`.
#![allow(dead_code)]

use axum::extract::State;
use axum::http::{StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use std::collections::HashMap;
use std::sync::Arc;

const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const OCI_TAR_LAYER: &str = "application/vnd.oci.image.layer.v1.tar";

/// An empty tar archive: two zero blocks.
const EMPTY_TAR: [u8; 1024] = [0; 1024];

/// The repository and tag the registry serves its image under.
pub const REPOSITORY: &str = "qontain-test/base";
pub const TAG: &str = "1";

struct Image {
    manifest: Vec<u8>,
    blobs: HashMap<String, Vec<u8>>,
}

/// Serves one image, an empty root with the given config `Env`, until
/// stopped.
pub struct Registry {
    port: u16,
    server: tokio::task::JoinHandle<()>,
}

impl Registry {
    pub async fn start(env: &[&str]) -> Self {
        let config = serde_json::to_vec(&serde_json::json!({ "config": { "Env": env } })).unwrap();
        let config_digest = qontain_oci::sha256_digest(&config);
        let layer_digest = qontain_oci::sha256_digest(&EMPTY_TAR);
        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": {"mediaType": OCI_CONFIG, "digest": config_digest, "size": config.len()},
            "layers": [{"mediaType": OCI_TAR_LAYER, "digest": layer_digest, "size": EMPTY_TAR.len()}],
        }))
        .unwrap();
        let image = Arc::new(Image {
            manifest,
            blobs: HashMap::from([(config_digest, config), (layer_digest, EMPTY_TAR.to_vec())]),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = axum::Router::new().fallback(serve).with_state(image);
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self { port, server }
    }

    /// The reference that pulls the image from this registry.
    pub fn image(&self) -> String {
        format!("127.0.0.1:{}/{REPOSITORY}:{TAG}", self.port)
    }

    /// Stop serving; pulls from it then fail as if the registry were down.
    pub async fn stop(self) {
        self.server.abort();
        let _ = self.server.await;
    }
}

async fn serve(State(image): State<Arc<Image>>, uri: Uri) -> Response {
    let path = uri.path();
    if path == format!("/v2/{REPOSITORY}/manifests/{TAG}") {
        return (
            [(header::CONTENT_TYPE, OCI_MANIFEST)],
            image.manifest.clone(),
        )
            .into_response();
    }
    let blob = path
        .strip_prefix(&format!("/v2/{REPOSITORY}/blobs/"))
        .and_then(|digest| image.blobs.get(digest));
    match blob {
        Some(blob) => blob.clone().into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
