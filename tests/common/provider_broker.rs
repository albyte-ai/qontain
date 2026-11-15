//! A broker in front of a scripted LLM provider upstream: the upstream
//! answers each path with a body sent in chunks, optionally spaced out, and
//! counts the requests that reached it; the broker resolves every known
//! provider host to it.
//!
//! Declared from a test file next to `network`:
//! `mod common { pub mod network; pub mod provider_broker; }`.
#![allow(dead_code)]

use super::network::{
    AGENT, BrokerFiles, RunningBroker, loopback_policy, serve_broker, serve_upstream, upstream_host,
};
use qontain::network::broker::{AgentPolicy, EgressBroker};
use qontain::spec::Budget;
use qontain::state::events::EventLog;
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const ANTHROPIC: &str = "api.anthropic.com";
pub const OPENAI: &str = "api.openai.com";
pub const BEDROCK: &str = "bedrock-runtime.us-east-1.amazonaws.com";
pub const GEMINI: &str = "generativelanguage.googleapis.com";
pub const AZURE: &str = "my-resource.openai.azure.com";
/// Every provider host the broker resolves to the scripted upstream.
pub const PROVIDER_HOSTS: [&str; 5] = [ANTHROPIC, OPENAI, BEDROCK, GEMINI, AZURE];

/// What the upstream sends for one request.
#[derive(Clone)]
pub struct Answer {
    pub content_type: &'static str,
    pub chunks: Vec<Vec<u8>>,
    /// The pause before every chunk after the first.
    pub gap: Duration,
}

impl Answer {
    /// One JSON body, sent at once.
    pub fn json(body: impl Into<Vec<u8>>) -> Self {
        Self {
            content_type: "application/json",
            chunks: vec![body.into()],
            gap: Duration::ZERO,
        }
    }

    /// `chunks` of `content_type`, `gap` apart.
    pub fn chunked<C: Into<Vec<u8>>>(
        content_type: &'static str,
        chunks: impl IntoIterator<Item = C>,
        gap: Duration,
    ) -> Self {
        Self {
            content_type,
            chunks: chunks.into_iter().map(Into::into).collect(),
            gap,
        }
    }
}

/// A running scripted upstream.
#[derive(Clone)]
pub struct ScriptedUpstream {
    pub addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    paths: Arc<Mutex<Vec<String>>>,
}

impl ScriptedUpstream {
    /// How many requests reached it.
    pub fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    /// The paths requested, in order.
    pub fn paths(&self) -> Vec<String> {
        self.paths.lock().expect("paths lock").clone()
    }
}

/// Serve `answer(path)` for every request on loopback.
pub async fn scripted_upstream(
    answer: impl Fn(&str) -> Answer + Clone + Send + Sync + 'static,
) -> ScriptedUpstream {
    let hits = Arc::new(AtomicUsize::new(0));
    let paths: Arc<Mutex<Vec<String>>> = Arc::default();
    let (counted, requested) = (hits.clone(), paths.clone());
    let router = axum::Router::new().fallback(move |uri: axum::http::Uri| {
        let (counted, requested, answer) = (counted.clone(), requested.clone(), answer.clone());
        async move {
            counted.fetch_add(1, Ordering::SeqCst);
            requested
                .lock()
                .expect("paths lock")
                .push(uri.path().to_string());
            let Answer {
                content_type,
                chunks,
                gap,
            } = answer(uri.path());
            let body = futures_util::stream::unfold(
                (chunks.into_iter(), true),
                move |(mut rest, first)| async move {
                    let chunk = rest.next()?;
                    if !first {
                        tokio::time::sleep(gap).await;
                    }
                    Some((Ok::<_, std::io::Error>(chunk), (rest, false)))
                },
            );
            (
                [("content-type", content_type)],
                axum::body::Body::from_stream(body),
            )
        }
    });
    let addr = serve_upstream(router).await;
    ScriptedUpstream { addr, hits, paths }
}

/// A budget from its YAML form, validated as a spec would be.
pub fn budget(yaml: &str) -> Budget {
    let budget: Budget = serde_yaml::from_str(yaml).expect("parse the budget");
    budget.validate().expect("a valid budget");
    budget
}

/// How [`ProviderBroker::start`] sets up the agent.
#[derive(Default)]
pub struct Setup {
    pub budget: Option<Budget>,
    /// `permissions.network.unmetered` entries.
    pub unmetered: Vec<String>,
    /// How long an unrefreshed reservation lives; the store's default if
    /// None.
    pub reservation_ttl: Option<Duration>,
}

/// A broker for [`AGENT`] in front of a scripted upstream.
pub struct ProviderBroker {
    pub broker: RunningBroker,
    pub upstream: ScriptedUpstream,
}

impl ProviderBroker {
    /// Start an upstream answering with `answer` and a broker resolving
    /// every provider host to it, `AGENT` allowed to reach those hosts and
    /// the upstream itself.
    pub async fn start(
        setup: Setup,
        answer: impl Fn(&str) -> Answer + Clone + Send + Sync + 'static,
    ) -> Self {
        let upstream = scripted_upstream(answer).await;
        let files = BrokerFiles::new();
        let mut usage =
            UsageStore::with_path(files.usage_path.clone()).expect("open the usage ledger");
        if let Some(ttl) = setup.reservation_ttl {
            usage = usage.with_reservation_ttl(ttl);
        }
        let mut broker = EgressBroker::new_insecure_for_tests(usage);
        for host in PROVIDER_HOSTS {
            broker = broker.with_test_resolution(host, upstream.addr);
        }
        let log = EventLog::create_at("test-run", files.events_path.clone())
            .expect("create the flight recorder");
        broker.attach_event_log(Arc::new(log)).await;
        let port = upstream.addr.port();
        let mut hosts: Vec<String> = PROVIDER_HOSTS
            .iter()
            .map(|h| format!("{h}:{port}"))
            .collect();
        hosts.push(upstream_host(upstream.addr));
        broker
            .try_register(AgentPolicy {
                budget: setup.budget,
                unmetered: setup.unmetered,
                ..loopback_policy(AGENT, &hosts)
            })
            .await
            .expect("register the agent");
        let addr = serve_broker(broker).await;
        Self {
            broker: RunningBroker { addr, files },
            upstream,
        }
    }

    /// The egress URL for `path` on `host`, at the upstream's port unless
    /// `host` names one.
    pub fn url(&self, host: &str, path: &str) -> String {
        if host.contains(':') {
            return self.broker.egress_url(host, path);
        }
        let host = format!("{host}:{}", self.upstream.addr.port());
        self.broker.egress_url(&host, path)
    }

    /// POST `body` as JSON to `path` on `host`: the status and the body.
    pub async fn post(&self, host: &str, path: &str, body: &str) -> (u16, String) {
        let response = reqwest::Client::new()
            .post(self.url(host, path))
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .expect("send through the broker");
        let status = response.status().as_u16();
        (status, response.text().await.expect("read the response"))
    }

    /// The `host` form egress URLs name the upstream itself by.
    pub fn upstream_host(&self) -> String {
        upstream_host(self.upstream.addr)
    }
}
