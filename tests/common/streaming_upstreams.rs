//! Local servers that stream their reply in chunks without a
//! `Content-Length`, and optionally break the connection off part way:
//! what an upstream, tool backend or destination agent does when it fails
//! mid-response.
//!
//! Declared next to `network`:
//! `mod common { pub mod network; pub mod streaming_upstreams; }`.
#![allow(dead_code)]

use super::network::serve_upstream;
use axum::body::{Body, Bytes};
use axum::http::{Response, StatusCode, header};
use std::net::SocketAddr;

/// How a streamed reply ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The last chunk is followed by the end of the body.
    Complete,
    /// The connection is cut after the last chunk, before the body ends.
    BrokenOff,
}

/// What a [`streaming_upstream`] answers every request with.
#[derive(Debug, Clone)]
pub struct Streamed {
    pub status: StatusCode,
    /// `None` sends no `Content-Type` at all.
    pub content_type: Option<&'static str>,
    pub chunks: Vec<String>,
    pub end: End,
}

impl Streamed {
    /// A `200` reply of `chunks` that ends as `end`.
    pub fn ok(content_type: &'static str, chunks: Vec<String>, end: End) -> Self {
        Self {
            status: StatusCode::OK,
            content_type: Some(content_type),
            chunks,
            end,
        }
    }

    fn response(&self) -> Response<Body> {
        use futures_util::StreamExt;
        let chunks: Vec<Result<Bytes, std::io::Error>> = self
            .chunks
            .iter()
            .map(|c| Ok(Bytes::from(c.clone())))
            .collect();
        let broken_off = self.end == End::BrokenOff;
        // The error waits one poll: on a pending body hyper flushes what it
        // has, so the head and the chunks are sent before the connection is
        // cut.
        let failure = futures_util::stream::once(async {
            tokio::task::yield_now().await;
            Err(std::io::Error::other("upstream broke off"))
        })
        .filter(move |_| std::future::ready(broken_off));
        let body = futures_util::stream::iter(chunks).chain(failure);
        let mut response = Response::new(Body::from_stream(body));
        *response.status_mut() = self.status;
        if let Some(ct) = self.content_type {
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                ct.parse().expect("a valid content type"),
            );
        }
        response
    }
}

/// Serve `reply` to every request on loopback; its address.
pub async fn streaming_upstream(reply: Streamed) -> SocketAddr {
    serve_upstream(axum::Router::new().fallback(move || {
        let reply = reply.clone();
        async move { reply.response() }
    }))
    .await
}
