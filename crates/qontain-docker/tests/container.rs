//! `DockerBackend` (`src/container.rs`) against the host's daemon; each test
//! is skipped, with a note, where there is none. Names carry the process
//! id, so concurrent runs on one host never touch each other's containers.

use bollard::models::ContainerCreateBody;
use bollard::query_parameters::CreateContainerOptionsBuilder;
use qontain_docker::{DockerBackend, DockerContainerConfig};

/// Names the image the tests run, so CI can pull it from a mirror instead
/// of Docker Hub, whose anonymous pull limit shared runners hit.
const IMAGE_ENV: &str = "QONTAIN_TEST_BUSYBOX_IMAGE";
const DEFAULT_IMAGE: &str = "busybox:latest";

/// `QONTAIN_TEST_BUSYBOX_IMAGE`, or Docker Hub's busybox.
fn image() -> String {
    std::env::var(IMAGE_ENV)
        .ok()
        .filter(|image| !image.is_empty())
        .unwrap_or_else(|| DEFAULT_IMAGE.to_string())
}

async fn daemon() -> Option<DockerBackend> {
    let docker = DockerBackend::connect().await.ok();
    if docker.is_none() {
        eprintln!("SKIP: no docker daemon");
    }
    docker
}

fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", std::process::id())
}

/// Removes the test's container or network when dropped, so a failed
/// assertion leaves nothing on the host.
struct Leftover(&'static [&'static str], String);

impl Drop for Leftover {
    fn drop(&mut self) {
        let _ = std::process::Command::new("docker")
            .args(self.0)
            .arg(&self.1)
            .output();
    }
}

fn container_leftover(name: &str) -> Leftover {
    Leftover(&["rm", "-f"], name.to_string())
}

fn sleeping(name: &str) -> DockerContainerConfig {
    DockerContainerConfig {
        name: name.to_string(),
        image: image(),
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

async fn is_running(docker: &DockerBackend, name: &str) -> bool {
    docker
        .list_running("")
        .await
        .unwrap()
        .iter()
        .any(|c| c.name == name)
}

#[tokio::test]
async fn a_stale_container_of_ours_is_replaced_not_refused() {
    let Some(docker) = daemon().await else {
        return;
    };
    let name = unique("qontain-it-idempotent");
    let _leftover = container_leftover(&name);
    let first = docker.create_and_start(&sleeping(&name)).await.unwrap();
    let second = docker
        .create_and_start(&sleeping(&name))
        .await
        .expect("a second create with the same name reaps the first");
    assert_ne!(first.id, second.id);
    docker.remove(&name, true).await.unwrap();
}

/// A same-named container qontain did not create is someone else's: refuse
/// instead of force-removing it.
#[tokio::test]
async fn an_unrelated_container_with_the_same_name_is_never_removed() {
    let Some(docker) = daemon().await else {
        return;
    };
    let client = bollard::Docker::connect_with_local_defaults().unwrap();
    let name = unique("qontain-it-foreign");
    let _leftover = container_leftover(&name);
    docker.ensure_image(&image()).await.unwrap();
    client
        .create_container(
            Some(CreateContainerOptionsBuilder::new().name(&name).build()),
            ContainerCreateBody {
                image: Some(image()),
                cmd: Some(vec!["sleep".to_string(), "300".to_string()]),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let err = docker
        .create_and_start(&sleeping(&name))
        .await
        .expect_err("clobbered a foreign container");
    assert!(err.to_string().contains("not created by qontain"), "{err}");
    assert!(client.inspect_container(&name, None).await.is_ok());
    docker.remove(&name, true).await.unwrap();
}

#[tokio::test]
async fn containers_run_without_capabilities_or_new_privileges() {
    let Some(docker) = daemon().await else {
        return;
    };
    let client = bollard::Docker::connect_with_local_defaults().unwrap();
    let name = unique("qontain-it-hardened");
    let _leftover = container_leftover(&name);
    docker.create_and_start(&sleeping(&name)).await.unwrap();
    let host = client
        .inspect_container(&name, None)
        .await
        .unwrap()
        .host_config
        .unwrap();
    docker.remove(&name, true).await.unwrap();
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
    assert_eq!(host.memory_swap, host.memory, "no swap beyond the limit");
}

#[tokio::test]
async fn an_agent_network_is_created_once_and_removed() {
    let Some(docker) = daemon().await else {
        return;
    };
    let agent = unique("it-netagent");
    let _leftover = Leftover(&["network", "rm"], format!("qontain-{agent}"));
    let network = docker.create_agent_network(&agent, false).await.unwrap();
    assert_eq!(network, format!("qontain-{agent}"));
    assert_eq!(
        docker.create_agent_network(&agent, false).await.unwrap(),
        network,
        "an existing network is reused"
    );
    docker.remove_network(&network).await.unwrap();
    assert!(
        docker.remove_network(&network).await.is_err(),
        "still there"
    );
}

#[tokio::test]
async fn a_stopped_and_removed_container_is_no_longer_listed() {
    let Some(docker) = daemon().await else {
        return;
    };
    let name = unique("qontain-it-lifecycle");
    let _leftover = container_leftover(&name);
    docker.create_and_start(&sleeping(&name)).await.unwrap();
    assert!(is_running(&docker, &name).await);
    docker.stop(&name, 2).await.unwrap();
    docker.remove(&name, true).await.unwrap();
    assert!(!is_running(&docker, &name).await);
}
