use anyhow::Result;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

pub type HandlerFn =
    Arc<dyn Fn(Vec<u8>) -> Pin<Box<dyn Future<Output = Vec<u8>> + Send>> + Send + Sync>;

pub struct Agent {
    pub name: String,
    pub port: u16,
    handlers: Vec<(String, HandlerFn)>,
}

pub struct AgentBuilder {
    name: String,
    port: u16,
    handlers: Vec<(String, HandlerFn)>,
}

impl AgentBuilder {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            port: 8080,
            handlers: Vec::new(),
        }
    }

    pub fn port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    pub fn handler<F, Fut>(mut self, path: &str, f: F) -> Self
    where
        F: Fn(Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Vec<u8>> + Send + 'static,
    {
        let handler: HandlerFn = Arc::new(move |input| Box::pin(f(input)));
        self.handlers.push((path.to_string(), handler));
        self
    }

    pub fn build(self) -> Agent {
        Agent {
            name: self.name,
            port: self.port,
            handlers: self.handlers,
        }
    }
}

impl Agent {
    pub async fn serve(self) -> Result<()> {
        tracing::info!(name = %self.name, port = self.port, "Agent starting");

        let addr = std::net::SocketAddr::from(([0, 0, 0, 0], self.port));

        let mut router = axum::Router::new().route("/health", get(|| async { "ok" }));

        for (path, handler) in self.handlers {
            let handler = handler.clone();
            router = router.route(
                &path,
                post(move |State(h): State<HandlerFn>, body: Bytes| async move {
                    let input = body.to_vec();
                    let output = h(input).await;
                    (StatusCode::OK, output)
                })
                .with_state(handler),
            );
        }

        let listener = tokio::net::TcpListener::bind(addr).await?;
        tracing::info!("Listening on {}", addr);
        axum::serve(listener, router).await?;

        Ok(())
    }
}
