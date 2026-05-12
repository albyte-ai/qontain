use qontain::network::proxy::{PortProxy, TrafficDirection, TrafficRecord};
use qontain::network::{ExposedPort, NetworkManager};

#[test]
fn create_network_and_connect_agents() {
    let mut mgr = NetworkManager::new();
    mgr.create_network("test-net", "10.42.0.0/16");

    let ip1 = mgr
        .connect_agent(
            "test-net",
            "agent-a",
            vec![ExposedPort {
                port: 8080,
                protocol: "http".into(),
                label: Some("api".into()),
            }],
        )
        .unwrap();

    let ip2 = mgr.connect_agent("test-net", "agent-b", vec![]).unwrap();

    assert_eq!(ip1, "10.42.0.2");
    assert_eq!(ip2, "10.42.0.3");
}

#[test]
fn ip_assignment_never_exceeds_254() {
    let mut mgr = NetworkManager::new();
    mgr.create_network("big-net", "10.42.0.0/16");

    for i in 0..253 {
        let name = format!("agent-{}", i);
        let ip = mgr.connect_agent("big-net", &name, vec![]).unwrap();

        let parts: Vec<u8> = ip.split('.').map(|s| s.parse().unwrap()).collect();

        assert!(
            parts[3] >= 2 && parts[3] <= 254,
            "Fourth octet {} out of range for agent {}",
            parts[3],
            i
        );
    }
}

#[test]
fn reject_connection_to_nonexistent_network() {
    let mut mgr = NetworkManager::new();
    let err = mgr
        .connect_agent("nonexistent", "agent-a", vec![])
        .unwrap_err();
    assert!(err.to_string().contains("not found"));
}

#[test]
fn reject_connection_when_network_full() {
    let mut mgr = NetworkManager::new();
    mgr.create_network("small-net", "10.42.0.0/24");

    for i in 0..253 {
        mgr.connect_agent("small-net", &format!("agent-{}", i), vec![])
            .unwrap();
    }

    let err = mgr
        .connect_agent("small-net", "one-too-many", vec![])
        .unwrap_err();
    assert!(err.to_string().contains("maximum capacity"));
}

#[test]
fn get_network_returns_correct_network() {
    let mut mgr = NetworkManager::new();
    mgr.create_network("net-a", "10.42.0.0/16");
    mgr.create_network("net-b", "10.43.0.0/16");

    assert_eq!(mgr.get_network("net-a").unwrap().subnet, "10.42.0.0/16");
    assert_eq!(mgr.get_network("net-b").unwrap().subnet, "10.43.0.0/16");
    assert!(mgr.get_network("net-c").is_none());
}

#[tokio::test]
async fn port_proxy_add_and_check_route() {
    let proxy = PortProxy::new();

    proxy
        .add_route("agent-a", "agent-b", "10.42.0.3", 8080, "http")
        .await
        .unwrap();

    assert!(proxy.is_allowed("agent-a", 8080).await);
    assert!(!proxy.is_allowed("agent-a", 9090).await);
    assert!(!proxy.is_allowed("agent-b", 8080).await);
}

#[tokio::test]
async fn port_proxy_remove_route() {
    let proxy = PortProxy::new();

    proxy
        .add_route("agent-a", "agent-b", "10.42.0.3", 8080, "http")
        .await
        .unwrap();

    assert!(proxy.is_allowed("agent-a", 8080).await);
    proxy.remove_route("agent-a", 8080).await;
    assert!(!proxy.is_allowed("agent-a", 8080).await);
}

#[tokio::test]
async fn port_proxy_resolve_route() {
    let proxy = PortProxy::new();

    proxy
        .add_route("agent-a", "agent-b", "10.42.0.3", 8080, "grpc")
        .await
        .unwrap();

    let target = proxy.resolve_route("agent-a", 8080).await.unwrap();
    assert_eq!(target.dest_agent, "agent-b");
    assert_eq!(target.dest_ip, "10.42.0.3");
    assert_eq!(target.dest_port, 8080);
    assert_eq!(target.protocol, "grpc");

    assert!(proxy.resolve_route("agent-a", 9999).await.is_none());
}

#[tokio::test]
async fn traffic_log_records_and_retrieves() {
    let proxy = PortProxy::new();

    proxy
        .record_traffic(TrafficRecord {
            timestamp: 1000,
            source_agent: "agent-a".into(),
            dest_agent: "agent-b".into(),
            port: 8080,
            bytes: 1024,
            direction: TrafficDirection::Outbound,
        })
        .await;

    proxy
        .record_traffic(TrafficRecord {
            timestamp: 2000,
            source_agent: "agent-b".into(),
            dest_agent: "agent-c".into(),
            port: 9090,
            bytes: 512,
            direction: TrafficDirection::Outbound,
        })
        .await;

    let all = proxy.get_traffic_log(None).await;
    assert_eq!(all.len(), 2);

    let agent_a = proxy.get_traffic_log(Some("agent-a")).await;
    assert_eq!(agent_a.len(), 1);
    assert_eq!(agent_a[0].bytes, 1024);

    let agent_b = proxy.get_traffic_log(Some("agent-b")).await;
    assert_eq!(agent_b.len(), 2); // both source and dest
}

#[tokio::test]
async fn traffic_log_bounded_size() {
    let proxy = PortProxy::new();

    // Write more than the max limit
    for i in 0..10_100 {
        proxy
            .record_traffic(TrafficRecord {
                timestamp: i as u64,
                source_agent: "agent-a".into(),
                dest_agent: "agent-b".into(),
                port: 8080,
                bytes: 100,
                direction: TrafficDirection::Outbound,
            })
            .await;
    }

    let log = proxy.get_traffic_log(None).await;
    assert!(
        log.len() <= 10_000,
        "Log should be bounded to 10000 entries, got {}",
        log.len()
    );

    // The oldest entries should have been evicted
    assert_eq!(log[0].timestamp, 100);
}

#[tokio::test]
async fn route_count() {
    let proxy = PortProxy::new();
    assert_eq!(proxy.route_count().await, 0);

    proxy
        .add_route("a", "b", "10.0.0.1", 80, "http")
        .await
        .unwrap();
    proxy
        .add_route("a", "c", "10.0.0.2", 90, "http")
        .await
        .unwrap();
    assert_eq!(proxy.route_count().await, 2);
}

#[test]
fn network_manager_default_trait() {
    let mgr = NetworkManager::default();
    assert!(mgr.get_network("anything").is_none());
}

#[tokio::test]
async fn port_proxy_default_trait() {
    let proxy = PortProxy::default();
    assert_eq!(proxy.route_count().await, 0);
}
