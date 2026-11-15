#![allow(dead_code)]

use axum::body::{Body, Bytes};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use qontain_oci::sha256_digest;
use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};

pub const TOKEN: &str = "test-token";
pub const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub const GZIP_LAYER: &str = "application/vnd.oci.image.layer.v1.tar+gzip";

#[derive(Default)]
pub struct Registry {
    pub blobs: HashMap<String, Vec<u8>>,
    pub manifests: HashMap<String, Vec<u8>>,
    pub uploads: usize,
    /// Append a byte to every blob served.
    pub tamper: bool,
    /// Serve blobs without a content length.
    pub chunked: bool,
    /// Send only the first byte of each blob, then break the connection.
    pub broken: bool,
    /// Answer every /v2 request with this status.
    pub fail: Option<u16>,
    /// Demand a bearer token issued only for user:pass.
    pub auth: bool,
    /// Hand out upload locations on this host instead of a relative path.
    pub location_host: Option<String>,
    /// (method, path, authorization header) of every request.
    pub seen: Vec<(Method, String, Option<String>)>,
    pub blob_gets: HashMap<String, usize>,
}

pub type Shared = Arc<Mutex<Registry>>;

impl Registry {
    pub fn blob(&mut self, data: &[u8]) -> (String, u64) {
        let digest = sha256_digest(data);
        self.blobs.insert(digest.clone(), data.to_vec());
        (digest, data.len() as u64)
    }

    /// Store a manifest under `tag` and under its digest.
    pub fn manifest(&mut self, tag: &str, raw: &[u8]) -> String {
        let digest = sha256_digest(raw);
        self.manifests.insert(tag.to_string(), raw.to_vec());
        self.manifests.insert(digest.clone(), raw.to_vec());
        digest
    }

    /// An image with `config` and gzipped tar `layers`; returns the
    /// manifest digest.
    pub fn image(&mut self, tag: &str, config: serde_json::Value, layers: &[Vec<u8>]) -> String {
        let raw = self.image_manifest(config, layers);
        self.manifest(tag, &raw)
    }

    pub fn image_manifest(&mut self, config: serde_json::Value, layers: &[Vec<u8>]) -> Vec<u8> {
        let (config_digest, config_size) = self.blob(&serde_json::to_vec(&config).unwrap());
        let layers: Vec<_> = layers
            .iter()
            .map(|layer| {
                let (digest, size) = self.blob(layer);
                serde_json::json!({"mediaType": GZIP_LAYER, "digest": digest, "size": size})
            })
            .collect();
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                       "digest": config_digest, "size": config_size},
            "layers": layers,
        }))
        .unwrap()
    }
}

pub fn host_config(env: &[&str]) -> serde_json::Value {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    serde_json::json!({"os": "linux", "architecture": arch, "config": {"Env": env}})
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

async fn handle(
    State(state): State<Shared>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let path = uri.path().to_string();
    let authorization = header(&headers, "authorization").map(str::to_string);
    let mut reg = state.lock().unwrap();
    reg.seen
        .push((method.clone(), path.clone(), authorization.clone()));

    if path == "/token" {
        return if authorization.as_deref() == Some("Basic dXNlcjpwYXNz") {
            axum::Json(serde_json::json!({ "token": TOKEN })).into_response()
        } else {
            StatusCode::UNAUTHORIZED.into_response()
        };
    }
    let open_upload = path.starts_with("/upload/") && reg.location_host.is_some();
    if reg.auth && !open_upload && authorization != Some(format!("Bearer {TOKEN}")) {
        let host = header(&headers, "host").unwrap();
        let challenge = format!(r#"Bearer realm="http://{host}/token",service="fake""#);
        return (StatusCode::UNAUTHORIZED, [("www-authenticate", challenge)]).into_response();
    }
    if let Some(status) = reg.fail {
        return StatusCode::from_u16(status).unwrap().into_response();
    }
    if method == Method::PUT && path.starts_with("/upload/") {
        let digest = query["digest"].clone();
        assert_eq!(
            sha256_digest(&body),
            digest,
            "uploaded bytes match the digest"
        );
        reg.blobs.insert(digest, body.to_vec());
        return StatusCode::CREATED.into_response();
    }
    let Some(rest) = path.strip_prefix("/v2/") else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if method == Method::POST && rest.ends_with("/blobs/uploads/") {
        reg.uploads += 1;
        let location = match &reg.location_host {
            Some(host) => format!("http://{host}/upload/{}", reg.uploads),
            None => format!("/upload/{}", reg.uploads),
        };
        return (StatusCode::ACCEPTED, [("location", location)]).into_response();
    }
    if let Some((_, digest)) = rest.split_once("/blobs/") {
        let digest = digest.to_string();
        let Some(mut blob) = reg.blobs.get(&digest).cloned() else {
            return StatusCode::NOT_FOUND.into_response();
        };
        if method == Method::HEAD {
            return StatusCode::OK.into_response();
        }
        *reg.blob_gets.entry(digest).or_default() += 1;
        if reg.tamper {
            blob.push(0);
        }
        if reg.broken {
            use tokio_stream::StreamExt;
            let first = Bytes::copy_from_slice(&blob[..1]);
            // Yielding between the first byte and the error lets hyper send
            // the head and that byte before the connection breaks.
            let chunks = tokio_stream::iter([Some(first), None]).then(|chunk| async move {
                match chunk {
                    Some(bytes) => Ok(bytes),
                    None => {
                        tokio::task::yield_now().await;
                        Err(std::io::Error::other("connection lost"))
                    }
                }
            });
            return Body::from_stream(chunks).into_response();
        }
        if reg.chunked {
            let chunks: Vec<Result<Bytes, std::io::Error>> = blob
                .chunks(64 << 10)
                .map(|c| Ok(Bytes::copy_from_slice(c)))
                .collect();
            return Body::from_stream(tokio_stream::iter(chunks)).into_response();
        }
        return blob.into_response();
    }
    if let Some((_, reference)) = rest.split_once("/manifests/") {
        if method == Method::PUT {
            assert_eq!(header(&headers, "content-type"), Some(OCI_MANIFEST));
            reg.manifest(reference, &body);
            return StatusCode::CREATED.into_response();
        }
        return match reg.manifests.get(reference) {
            Some(m) => m.clone().into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    StatusCode::NOT_FOUND.into_response()
}

pub struct Server {
    pub host: String,
    pub state: Shared,
    task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Server {
    pub async fn start() -> Self {
        let state: Shared = Arc::default();
        let app = axum::Router::new()
            .fallback(handle)
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = Some(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap()
        }));
        Self {
            host: format!("127.0.0.1:{port}"),
            state,
            task: std::sync::Mutex::new(task),
        }
    }

    pub fn reg(&self) -> std::sync::MutexGuard<'_, Registry> {
        self.state.lock().unwrap()
    }

    /// Stop listening, so the next request fails to connect.
    pub async fn stop(&self) {
        let task = self.task.lock().unwrap().take().expect("server running");
        task.abort();
        let _ = task.await;
    }
}

/// A gzipped tar built with the tar crate.
pub fn layer(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::fast(),
    ));
    for (path, content) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        builder.append_data(&mut header, path, *content).unwrap();
    }
    builder.into_inner().unwrap().finish().unwrap()
}

/// A gzipped tar of raw ustar entries `(path, typeflag, link target)`,
/// for archives the tar crate refuses to write.
pub fn raw_layer(entries: &[(&str, u8, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (path, kind, link) in entries {
        let mut header = [0u8; 512];
        header[..path.len()].copy_from_slice(path.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        header[124..136].copy_from_slice(b"00000000000\0");
        header[136..148].copy_from_slice(b"00000000000\0");
        header[156] = *kind;
        header[157..157 + link.len()].copy_from_slice(link.as_bytes());
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        header[148..156].copy_from_slice(b"        ");
        let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        out.extend_from_slice(&header);
    }
    out.extend_from_slice(&[0u8; 1024]);
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(&out).unwrap();
    encoder.finish().unwrap()
}

/// Serve `app` on 127.0.0.1 and a free port; its `host:port`.
pub async fn serve(app: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    host
}

pub fn files_in(dir: &std::path::Path) -> Vec<String> {
    match std::fs::read_dir(dir) {
        Ok(entries) => entries
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect(),
        Err(_) => Vec::new(),
    }
}
