//! Shared setup for the network integration tests: local upstreams, a
//! broker serving on loopback with its ledger and flight recorder in a
//! temporary directory, and waiting on a condition with a deadline.
//!
//! Declared from a test file as `mod common { pub mod network; }`. Each
//! test binary uses only some of these helpers.
#![allow(dead_code)]

use qontain::network::broker::{AgentPolicy, EgressBroker};
use qontain::state::events::{Event, EventLog};
use qontain::state::usage::{AgentUsage, UsageStore};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

/// The address every test listener binds: loopback, any free port.
pub const LOOPBACK_ANY_PORT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
/// The address requests from a test client arrive from.
pub const LOOPBACK_IP: &str = "127.0.0.1";
/// The agent most tests register.
pub const AGENT: &str = "agent";
/// How long [`wait_until`] waits by default before failing a test.
pub const WAIT_DEADLINE: Duration = Duration::from_secs(10);
/// How often [`wait_until`] checks its condition.
const WAIT_POLL: Duration = Duration::from_millis(5);

/// Serve `router` on loopback; its address.
pub async fn serve_upstream(router: axum::Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind(LOOPBACK_ANY_PORT)
        .await
        .expect("bind a loopback upstream");
    let addr = listener
        .local_addr()
        .expect("a bound listener has an address");
    tokio::spawn(async move { axum::serve(listener, router).await });
    addr
}

/// The `host:port` an egress URL names for a local upstream.
pub fn upstream_host(upstream: SocketAddr) -> String {
    format!("{LOOPBACK_IP}:{}", upstream.port())
}

/// A policy for `agent` attributed to loopback, allowed to reach `hosts`.
pub fn loopback_policy(agent: &str, hosts: &[String]) -> AgentPolicy {
    AgentPolicy {
        agent_name: agent.into(),
        source_ips: vec![LOOPBACK_IP.into()],
        allowed_hosts: hosts.to_vec(),
        ..Default::default()
    }
}

/// Bind `broker` on loopback and serve it in the background; its address.
pub async fn serve_broker(broker: EgressBroker) -> SocketAddr {
    let (addr, bound) = broker
        .bind(LOOPBACK_ANY_PORT)
        .await
        .expect("bind the broker on loopback");
    tokio::spawn(bound.serve());
    addr
}

/// A test broker whose usage ledger and flight recorder live in a
/// temporary directory, removed when it is dropped.
pub struct BrokerFiles {
    pub dir: tempfile::TempDir,
    pub usage_path: PathBuf,
    pub events_path: PathBuf,
}

impl BrokerFiles {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().expect("create a temporary directory");
        let usage_path = dir.path().join("usage.json");
        let events_path = dir.path().join("events.jsonl");
        Self {
            dir,
            usage_path,
            events_path,
        }
    }

    /// An insecure test broker over this ledger, its recorder attached.
    pub async fn broker(&self) -> EgressBroker {
        let usage = UsageStore::with_path(self.usage_path.clone()).expect("open the usage ledger");
        let broker = EgressBroker::new_insecure_for_tests(usage);
        let log = EventLog::create_at("test-run", self.events_path.clone())
            .expect("create the flight recorder");
        broker.attach_event_log(std::sync::Arc::new(log)).await;
        broker
    }

    /// Every event recorded so far.
    pub fn events(&self) -> Vec<Event> {
        if !self.events_path.exists() {
            return Vec::new();
        }
        EventLog::read_at(&self.events_path).expect("read the flight recorder")
    }

    /// What the ledger on disk holds for `agent`.
    pub fn usage(&self, agent: &str) -> AgentUsage {
        UsageStore::with_path(self.usage_path.clone())
            .expect("open the usage ledger")
            .get(agent)
            .expect("read the usage ledger")
    }
}

/// A running test broker: [`BrokerFiles`] plus the served address.
pub struct RunningBroker {
    pub addr: SocketAddr,
    pub files: BrokerFiles,
}

impl RunningBroker {
    /// Start a broker with `policies` registered, after `configure` has
    /// applied its `with_*` settings.
    pub async fn start(
        policies: Vec<AgentPolicy>,
        configure: impl FnOnce(EgressBroker) -> EgressBroker,
    ) -> Self {
        let files = BrokerFiles::new();
        let broker = configure(files.broker().await);
        for policy in policies {
            broker
                .try_register(policy)
                .await
                .expect("register a policy");
        }
        let addr = serve_broker(broker).await;
        Self { addr, files }
    }

    /// `http://<broker>/egress/{host}/{path}`.
    pub fn egress_url(&self, host: &str, path: &str) -> String {
        format!("http://{}/egress/{host}/{path}", self.addr)
    }

    /// `http://<broker>{path}`, for the broker's own routes.
    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    pub fn events(&self) -> Vec<Event> {
        self.files.events()
    }

    pub fn usage(&self, agent: &str) -> AgentUsage {
        self.files.usage(agent)
    }
}

/// Wait until `condition` holds, failing the test with `what` after
/// [`WAIT_DEADLINE`].
pub async fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + WAIT_DEADLINE;
    while !condition() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting until {what}"
        );
        tokio::time::sleep(WAIT_POLL).await;
    }
}
