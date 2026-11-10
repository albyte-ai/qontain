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

/// A same-named container qontain did not create is someone else's: refuse
/// instead of force-removing it.
#[tokio::test]
async fn an_unrelated_container_with_the_same_name_is_never_removed() {
    use bollard::models::ContainerCreateBody;
    use bollard::query_parameters::CreateContainerOptionsBuilder;

    let Some(docker) = backend().await else {
        eprintln!("SKIP: no docker daemon");
        return;
    };
    let client = bollard::Docker::connect_with_local_defaults().unwrap();
    let name = "qontain-it-foreign";
    let _ = docker.remove(name, true).await;
    docker.ensure_image("busybox:latest").await.unwrap();
    client
        .create_container(
            Some(CreateContainerOptionsBuilder::new().name(name).build()),
            ContainerCreateBody {
                image: Some("busybox:latest".to_string()),
                cmd: Some(vec!["sleep".to_string(), "300".to_string()]),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let err = docker
        .create_and_start(&base_config(name))
        .await
        .expect_err("clobbered a foreign container");
    assert!(err.to_string().contains("not created by qontain"), "{err}");
    assert!(client.inspect_container(name, None).await.is_ok());

    let _ = docker.remove(name, true).await;
}

#[tokio::test]
async fn containers_run_without_capabilities_or_new_privileges() {
    let Some(docker) = backend().await else {
        eprintln!("SKIP: no docker daemon");
        return;
    };
    let client = bollard::Docker::connect_with_local_defaults().unwrap();
    let name = "qontain-it-hardened";
    let _ = docker.remove(name, true).await;
    docker.create_and_start(&base_config(name)).await.unwrap();

    let host = client
        .inspect_container(name, None)
        .await
        .unwrap()
        .host_config
        .unwrap();
    assert_eq!(host.cap_drop, Some(vec!["ALL".to_string()]));
    assert!(
        host.security_opt
            .unwrap_or_default()
            .iter()
            .any(|o| o.starts_with("no-new-privileges"))
    );
    assert_eq!(host.privileged, Some(false));
    assert_eq!(host.init, Some(true));
    assert_eq!(host.pids_limit, Some(qontain_docker::DEFAULT_PIDS_LIMIT));
    assert_eq!(host.memory_swap, host.memory);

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

/// The kill-all fix: a pid-0 docker agent routed through the docker-aware
/// ContainerRuntime::stop_agent(force) must stop the CONTAINER and remove
/// its per-agent network — not just delete the state entry (the old bug
/// left containers running and qontain-<name> networks orphaned).
#[tokio::test]
async fn stop_agent_force_reaps_docker_container_and_network() {
    use qontain::runtime::{ContainerRuntime, Runtime};
    use qontain::state::{AgentState, StateStore};

    let Some(docker) = backend().await else {
        eprintln!("SKIP: no docker daemon");
        return;
    };

    // Isolate HOME so state.json is a fresh tempdir.
    let home = tempfile::tempdir().unwrap();
    unsafe {
        std::env::set_var("HOME", home.path());
    }

    let name = "qontain-it-killall";
    let net = format!("qontain-{name}");
    let _ = docker.remove(name, true).await;
    let _ = docker.remove_network(&net).await;

    // Start a real container + its per-agent network, exactly like the
    // docker start path does.
    docker.create_agent_network(name, false).await.unwrap();
    let mut cfg = base_config(name);
    cfg.network_mode = Some(net.clone());
    let running = docker.create_and_start(&cfg).await.unwrap();

    // Register it in state as a docker agent (pid 0), as the runtime does.
    let store = StateStore::with_path(home.path().join(".qontain").join("state.json")).unwrap();
    store
        .register_agent(AgentState {
            id: running.id.clone(),
            name: name.into(),
            image: "busybox:latest".into(),
            pid: 0,
            ports: vec![],
            started_at: "0".into(),
            isolation: "docker".into(),
            cgroup_path: None,
            container_ip: None,
            ..Default::default()
        })
        .unwrap();

    // The kill-all teardown path: force stop_agent via the runtime.
    let runtime = ContainerRuntime::new().await.unwrap();
    runtime.stop_agent(&running.id, true, 0).await.unwrap();

    // Container must be gone (not merely de-tracked).
    let still_running = docker.list_running("").await.unwrap();
    assert!(
        !still_running.iter().any(|c| c.name == name),
        "kill-all left the docker container running"
    );
    // Per-agent network must be gone (removing it again should error = absent).
    let net_removed = docker.remove_network(&net).await.is_err();
    assert!(net_removed, "kill-all leaked the per-agent network {net}");

    // State entry cleared too.
    assert!(store.get_agent(&running.id).unwrap().is_none());
}
