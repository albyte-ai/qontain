//! A docker agent's host firewall (`src/runtime/backend/docker/host_firewall.rs`)
//! is kept while it lives. Needs root
//! (iptables) and a docker daemon, so it skips otherwise; where it must
//! run, a skip is a failure:
//!
//!   sudo -E env PATH=$PATH QONTAIN_REQUIRE_PRIVILEGED_TESTS=1 \
//!     cargo test --features docker --test runtime_backend_docker_host_firewall
//!
//! Its own test binary, because it sets HOME.

#![cfg(all(feature = "docker", target_os = "linux"))]

#[path = "common/runtime.rs"]
mod runtime_fixtures;

use qontain::runtime::broker_session::BrokerSession;
use qontain::runtime::{ContainerRuntime, Runtime, StartConfig};
use qontain::spec::AgentSpec;
use qontain_docker::DockerBackend;
use std::process::Command;
use std::time::{Duration, Instant};

async fn privileged() -> Option<DockerBackend> {
    let root = unsafe { libc::geteuid() } == 0
        && Command::new("iptables")
            .arg("-S")
            .output()
            .is_ok_and(|o| o.status.success());
    let docker = if root {
        DockerBackend::connect().await.ok()
    } else {
        None
    };
    if docker.is_none() {
        qontain_native::skip_privileged_test("needs root, iptables and a docker daemon");
    }
    docker
}

/// The INPUT rules on `bridge`, as `iptables -S` prints them.
fn bridge_rules(bridge: &str) -> Vec<String> {
    let output = Command::new("iptables")
        .args(["-S", "INPUT"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|l| l.contains(&format!("-i {bridge} ")))
        .map(String::from)
        .collect()
}

/// The 1-based position of `rule` (an `iptables -S INPUT` line) in INPUT.
fn rule_number(rule: &str) -> usize {
    let output = Command::new("iptables")
        .args(["-S", "INPUT"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|l| l.starts_with("-A INPUT"))
        .position(|l| l == rule)
        .expect("the rule is installed")
        + 1
}

#[tokio::test]
async fn a_deleted_docker_firewall_rule_comes_back_or_the_agent_stops() {
    let name = &format!("qontain-it-fwdrift-{}", std::process::id());
    let home = tempfile::tempdir().unwrap();
    let probe = tempfile::tempdir().unwrap();
    std::fs::write(probe.path().join("run.sh"), "#!/bin/sh\nexec sleep 120\n").unwrap();
    for path in [probe.path().to_path_buf(), probe.path().join("run.sh")] {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let spec = AgentSpec::parse(&format!(
        "name: {name}\nversion: \"0.1\"\nruntime:\n  base: {}\n  isolation: container\n\
         model: none\nvolumes:\n  - {}:/probe:ro\nentrypoint: /probe/run.sh\n",
        runtime_fixtures::busybox_image(),
        probe.path().display()
    ))
    .unwrap();
    let Some(docker) = privileged().await else {
        return;
    };
    // SAFETY: the only test in this binary, so no other thread reads these.
    unsafe {
        std::env::set_var("HOME", home.path());
        std::env::remove_var("QONTAIN_MOCK_RUNTIME");
    }
    let _ = docker.remove(name, true).await;
    let _ = docker.remove_network(&format!("qontain-{name}")).await;
    let session = BrokerSession::start_for_run().await.unwrap();
    let runtime = ContainerRuntime::new().await.unwrap();
    let id = runtime
        .start_agent(
            &spec,
            &StartConfig {
                name: name.to_string(),
                ports: vec![],
                env: vec![],
                network: None,
                broker: Some(session.handle()),
                reset_usage: None,
            },
        )
        .await
        .unwrap();
    let bridge = docker
        .network_bridge(&format!("qontain-{name}"))
        .await
        .unwrap();
    let intact = bridge_rules(&bridge);
    assert_eq!(intact.len(), 3, "{intact:#?}");

    // The catch-all reject: put back at the top, it would shut the broker
    // out too, so it has to go back below the accepts.
    let reject = intact
        .iter()
        .find(|l| l.contains("-j REJECT"))
        .unwrap()
        .clone();
    // By position: the listed rule quotes its comment, which does not
    // survive being split back into arguments.
    let position = rule_number(&reject);
    assert!(
        Command::new("iptables")
            .args(["-D", "INPUT", &position.to_string()])
            .status()
            .unwrap()
            .success()
    );
    assert!(!bridge_rules(&bridge).contains(&reject), "not deleted");

    let deadline = Instant::now() + qontain_firewall::FIREWALL_CHECK_INTERVAL * 5;
    loop {
        if bridge_rules(&bridge) == intact {
            break;
        }
        if !runtime.is_agent_running(&id).await.unwrap_or(false) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the rule stayed deleted and the agent kept running: {:#?}",
            bridge_rules(&bridge)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    runtime.stop_agent(&id, true, 0).await.unwrap();
    assert!(
        bridge_rules(&bridge).is_empty(),
        "{:#?}",
        bridge_rules(&bridge)
    );
}
