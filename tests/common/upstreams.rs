//! Local servers standing in for what the broker forwards to (provider
//! upstreams, tool backends, channel destinations): one that records every
//! request and answers each with a fixed reply, and one that drops every
//! connection.
//!
//! Declared next to `network`: `mod common { pub mod network; pub mod upstreams; }`.
#![allow(dead_code)]

use super::network::{LOOPBACK_ANY_PORT, serve_upstream};
use axum::body::Bytes;
use axum::http::{HeaderMap, Method, Uri};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

/// One request a [`RecordingUpstream`] received.
#[derive(Debug, Clone)]
pub struct Received {
    pub method: String,
    /// Path and query.
    pub target: String,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl Received {
    /// Every value of header `name`.
    pub fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .get_all(name)
            .iter()
            .map(|v| v.to_str().unwrap_or_default())
            .collect()
    }

    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// What a [`RecordingUpstream`] answers every request with.
#[derive(Debug, Clone)]
pub struct Reply {
    pub content_type: &'static str,
    pub body: String,
}

impl Reply {
    pub fn new(content_type: &'static str, body: impl Into<String>) -> Self {
        Self {
            content_type,
            body: body.into(),
        }
    }

    pub fn json(body: impl Into<String>) -> Self {
        Self::new("application/json", body)
    }
}

/// A loopback server that records every request and answers `200` with
/// its [`Reply`].
pub struct RecordingUpstream {
    pub addr: SocketAddr,
    received: Arc<Mutex<Vec<Received>>>,
}

impl RecordingUpstream {
    pub async fn start(reply: Reply) -> Self {
        let received: Arc<Mutex<Vec<Received>>> = Arc::default();
        let log = received.clone();
        let router = axum::Router::new().fallback(
            move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
                let log = log.clone();
                let reply = reply.clone();
                async move {
                    log.lock().unwrap().push(Received {
                        method: method.to_string(),
                        target: uri
                            .path_and_query()
                            .map(|p| p.to_string())
                            .unwrap_or_default(),
                        headers,
                        body,
                    });
                    ([("content-type", reply.content_type)], reply.body)
                }
            },
        );
        let addr = serve_upstream(router).await;
        Self { addr, received }
    }

    /// Every request received so far, in order.
    pub fn received(&self) -> Vec<Received> {
        self.received.lock().unwrap().clone()
    }

    pub fn hits(&self) -> usize {
        self.received.lock().unwrap().len()
    }
}

/// A loopback listener that accepts every connection and closes it without
/// answering.
pub async fn dropping_upstream() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind(LOOPBACK_ANY_PORT)
        .await
        .expect("bind a loopback listener");
    let addr = listener
        .local_addr()
        .expect("a bound listener has an address");
    tokio::spawn(async move {
        while let Ok((connection, _)) = listener.accept().await {
            drop(connection);
        }
    });
    addr
}
