use qontain::network::broker::{AgentPolicy, EgressBroker};
use qontain::state::usage::UsageStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// POST over a Unix socket; returns (status, body).
async fn post(socket: &std::path::Path, path: &str) -> (u16, String) {
    let mut stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: broker\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    let status = response.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body = response
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or_default()
        .to_string();
    (status, body)
}

#[tokio::test]
async fn unix_socket_requests_are_attributed_to_the_socket_agent() {
    let dir = tempfile::tempdir().unwrap();
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("usage.json")).unwrap(),
    );
    broker
        .register(AgentPolicy {
            agent_name: "worker".into(),
            source_ips: vec!["0.77.1.2".into()],
            allowed_hosts: vec![],
            budget: None,
            tools_allowed: vec!["lookup".into()],
        })
        .await;

    let worker_sock = dir.path().join("worker.sock");
    let stranger_sock = dir.path().join("stranger.sock");
    for (path, addr) in [(&worker_sock, "0.77.1.2:0"), (&stranger_sock, "0.77.9.9:0")] {
        let bound = broker.bind_unix(path, addr.parse().unwrap()).await.unwrap();
        tokio::spawn(bound.serve());
    }

    // The worker's socket gets the worker's policy: an allowed tool passes
    // the policy check and fails only for lack of a host backend.
    let (status, body) = post(&worker_sock, "/tools/lookup").await;
    assert_eq!(status, 501, "{body}");
    let (status, body) = post(&worker_sock, "/tools/other").await;
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("tools_allowed"), "{body}");

    // A socket attributed to an unregistered address is an unknown source.
    let (status, body) = post(&stranger_sock, "/tools/lookup").await;
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("unknown source"), "{body}");
}
