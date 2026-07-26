//! Real docker-backend integration tests. Gated on the `docker` feature
//! AND a reachable daemon — skipped (pass with a note) otherwise, so they
//! never break CI on a machine without docker.
//!
//! Run with: cargo test --features docker --test docker_integration_test

#![cfg(feature = "docker")]

use qontain_docker::{DockerBackend, DockerContainerConfig};

async fn backend() -> Option<DockerBackend> {
    DockerBackend::connect().await.ok()
}

fn base_config(name: &str) -> DockerContainerConfig {
    DockerContainerConfig {
        name: name.to_string(),
        image: "busybox:latest".to_string(),
        command: vec!["sleep".into(), "300".into()],
        env: vec![],
        ports: vec![],
        volumes: vec![],
        memory_bytes: Some(64 * 1024 * 1024),
        cpu_quota: None,
        network_mode: None,
        extra_hosts: vec![],
    }
}

#[tokio::test]
async fn create_is_idempotent_over_stale_container() {
    let Some(docker) = backend().await else {
        eprintln!("SKIP: no docker daemon");
        return;
    };
    let name = "qontain-it-idempotent";
    let _ = docker.remove(name, true).await;

    // First create
    let c1 = docker
        .create_and_start(&base_config(name))
        .await
        .expect("first create");
    // Second create with the SAME name must reap the stale one, not 409.
    let c2 = docker
        .create_and_start(&base_config(name))
        .await
        .expect("second create must reap and succeed");
    assert_ne!(c1.id, c2.id, "should be a fresh container");

    let _ = docker.remove(name, true).await;
}

#[tokio::test]
async fn per_agent_networks_are_created_and_removed() {
    let Some(docker) = backend().await else {
        eprintln!("SKIP: no docker daemon");
        return;
    };
    let agent = "it-netagent";
    let net = docker
        .create_agent_network(agent, false)
        .await
        .expect("create network");
    assert_eq!(net, "qontain-it-netagent");

    // Idempotent: creating again returns the same name, no error
    let net2 = docker.create_agent_network(agent, false).await.unwrap();
    assert_eq!(net, net2);

    docker.remove_network(&net).await.expect("remove network");
}

#[tokio::test]
async fn stop_and_remove_lifecycle() {
    let Some(docker) = backend().await else {
        eprintln!("SKIP: no docker daemon");
        return;
    };
    let name = "qontain-it-lifecycle";
    let _ = docker.remove(name, true).await;

    docker.create_and_start(&base_config(name)).await.unwrap();
    // Running -> shows up in list
    let running = docker.list_running("").await.unwrap();
    assert!(running.iter().any(|c| c.name == name));

    docker.stop(name, 2).await.unwrap();
    docker.remove(name, true).await.unwrap();

    let running = docker.list_running("").await.unwrap();
    assert!(!running.iter().any(|c| c.name == name));
}
