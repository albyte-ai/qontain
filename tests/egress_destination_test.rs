//! A real (TLS) broker never connects to private, loopback or link-local
//! addresses for an agent, whether the host is a name that resolves there
//! or an IP literal.
use qontain::network::broker::{AgentPolicy, EgressBroker};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;

#[tokio::test]
async fn egress_to_private_addresses_is_refused_before_connecting() {
    let dir = tempfile::tempdir().unwrap();
    let broker = EgressBroker::new(UsageStore::with_path(dir.path().join("u.json")).unwrap());
    broker
        .try_register(AgentPolicy {
            agent_name: "a".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec![
                "localhost".into(),
                "127.0.0.1".into(),
                "169.254.169.254".into(),
                "10.0.0.7:8080".into(),
            ],
            ..Default::default()
        })
        .await
        .unwrap();
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });
    let client = reqwest::Client::new();
    for host in ["localhost", "127.0.0.1", "169.254.169.254", "10.0.0.7:8080"] {
        let r = client
            .get(format!("http://{addr}/egress/{host}/latest/meta-data"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403, "{host}");
        let body = r.text().await.unwrap();
        assert!(body.contains("address"), "{host}: {body}");
    }
}
