//! Base images and the local agent image store (`src/runtime/image.rs`).
//! HOME points at a temporary directory for this whole binary.

#[path = "common/registry.rs"]
mod registry;
#[path = "common/runtime.rs"]
mod runtime_fixtures;

use qontain::runtime::image::{ImageBuilder, agent_image_store, pull_base};
use qontain::spec::AgentSpec;
use qontain::spec::ComposeSpec;
use qontain::spec::agent::IsolationType;
use registry::Registry;
use rstest::rstest;
use runtime_fixtures::{EnvVar, env_lock, isolated_home};

fn spec(base: &str) -> AgentSpec {
    AgentSpec::parse(&format!(
        "name: imaged\nversion: \"1.0\"\nruntime:\n  base: \"{base}\"\nmodel: none\nentrypoint: a.py\n"
    ))
    .unwrap()
}

#[rstest]
#[case::cached(false)]
#[case::no_cache(true)]
#[tokio::test]
async fn a_mock_build_pulls_nothing_and_returns_a_fresh_id(#[case] no_cache: bool) {
    isolated_home();
    let _env = env_lock().await;
    let _mock = EnvVar::set("QONTAIN_MOCK_RUNTIME", Some("1"));
    let builder = ImageBuilder::new().unwrap();
    // Nothing listens on port 1: a pull would fail the build.
    let spec = spec("127.0.0.1:1/never/pulled:1");
    let first = builder.build(&spec, "img:v1", no_cache).await.unwrap();
    let second = builder.build(&spec, "img:v1", no_cache).await.unwrap();
    assert!(uuid::Uuid::parse_str(&first).is_ok(), "{first}");
    assert_ne!(first, second);
}

#[tokio::test]
async fn a_build_pulls_the_base_image_into_the_home_cache() {
    let home = isolated_home();
    let _env = env_lock().await;
    let registry = Registry::start(&["LANG=C.UTF-8"]).await;
    let builder = ImageBuilder::new().unwrap();
    let id = builder
        .build(&spec(&registry.image()), "img:v2", false)
        .await
        .unwrap();
    assert!(uuid::Uuid::parse_str(&id).is_ok(), "{id}");
    let cached = qontain_oci::ImageStore::new(&home.join(".qontain/images"))
        .unwrap()
        .cached(&registry.image())
        .unwrap()
        .expect("the image is in the home cache");
    assert_eq!(cached.env, ["LANG=C.UTF-8"]);
}

#[tokio::test]
async fn a_build_whose_base_cannot_be_pulled_fails() {
    isolated_home();
    let _env = env_lock().await;
    let port = runtime_fixtures::free_port();
    let err = ImageBuilder::new()
        .unwrap()
        .build(
            &spec(&format!("127.0.0.1:{port}/nothing/here:1")),
            "x",
            false,
        )
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains(&port.to_string()), "{err:#}");
}

#[tokio::test]
async fn an_unreachable_registry_falls_back_to_the_cached_copy() {
    let dir = tempfile::tempdir().unwrap();
    let store = qontain_oci::ImageStore::new(dir.path()).unwrap();
    let registry = Registry::start(&["A=1"]).await;
    let image = registry.image();
    let fresh = pull_base(&store, &image).await.unwrap();
    assert_eq!(fresh.outcome, qontain_oci::PullOutcome::Fresh);
    assert_eq!(fresh.env, ["A=1"]);

    registry.stop().await;
    let cached = pull_base(&store, &image).await.unwrap();
    assert!(
        matches!(
            cached.outcome,
            qontain_oci::PullOutcome::CachedFallback { .. }
        ),
        "{:?}",
        cached.outcome
    );
    assert_eq!(cached.rootfs, fresh.rootfs);
    assert_eq!(cached.env, ["A=1"]);
}

#[test]
fn the_agent_image_store_lives_under_home() {
    let home = isolated_home();
    agent_image_store().unwrap();
    assert!(home.join(".qontain/agent-images").is_dir());
}

/// Compose resolves `image:` in the local agent image store first: a built
/// image starts from its own spec with the compose fields on top, and its
/// own grants are refused unless accepted.
#[test]
fn compose_starts_from_a_local_agent_image_and_applies_its_own_fields() {
    let home = isolated_home();
    let context = tempfile::tempdir().unwrap();
    let file = context.path().join("Qontainfile.yaml");
    std::fs::write(
        &file,
        "name: imaged\nversion: \"2.0\"\nruntime:\n  base: python:3.12-slim\n  isolation: microvm\n\
         model: none\ntools: [search]\npermissions:\n  network:\n    outbound: [api.anthropic.com]\n\
         budget:\n  max_tool_calls: 5\nentrypoint: agent.py\n",
    )
    .unwrap();
    std::fs::write(context.path().join("agent.py"), "#!/usr/bin/env python3\n").unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_qontain"))
        .env("HOME", home)
        .env("QONTAIN_MOCK_RUNTIME", "1")
        .arg("build")
        .arg("--file")
        .arg(&file)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let compose = ComposeSpec::parse(
        "agents:\n  from-image:\n    image: imaged:2.0\n    budget: {max_tool_calls: 1}\n\
         \x20   accept_image_policy: true\n\
         \x20 overridden:\n    image: imaged:2.0\n    isolation: container\n    tools: [calc]\n\
         \x20   outbound: [api.openai.com]\n  plain:\n    image: python:3.12-slim\n\
         \x20 unaccepted:\n    image: imaged:2.0\n\
         \x20 tools-inherited:\n    image: imaged:2.0\n    outbound: []\n\
         \x20 narrowed:\n    image: imaged:2.0\n    outbound: []\n    tools: []\n",
    )
    .unwrap();

    let err = compose.agents["unaccepted"]
        .to_agent_spec("unaccepted")
        .unwrap_err()
        .to_string();
    for needle in [
        "imaged:2.0",
        "[api.anthropic.com]",
        "tools [search]",
        "max_tool_calls=5",
        "Set `outbound:` and `tools:`",
        "accept_image_policy: true",
    ] {
        assert!(err.contains(needle), "{needle}: {err}");
    }
    let err = compose.agents["tools-inherited"]
        .to_agent_spec("tools-inherited")
        .unwrap_err()
        .to_string();
    assert!(err.contains("Set `tools:` on the service"), "{err}");
    assert!(err.contains("outbound hosts []"), "{err}");
    let spec = compose.agents["narrowed"]
        .to_agent_spec("narrowed")
        .unwrap();
    assert!(spec.permissions.network.outbound.is_empty());
    assert!(spec.broker_tools().is_empty());

    let spec = compose.agents["from-image"]
        .to_agent_spec("from-image")
        .unwrap();
    assert_eq!(spec.name, "from-image");
    assert_eq!(spec.runtime.isolation, IsolationType::MicroVM);
    assert_eq!(spec.entrypoint, "/app/agent.py");
    assert!(
        spec.volumes.iter().any(|v| v.ends_with(":/app:ro")),
        "{:?}",
        spec.volumes
    );
    assert_eq!(spec.broker_tools(), vec!["search"]);
    assert_eq!(spec.permissions.network.outbound, vec!["api.anthropic.com"]);
    assert_eq!(spec.budget.unwrap().max_tool_calls, Some(1));

    let spec = compose.agents["overridden"]
        .to_agent_spec("overridden")
        .unwrap();
    assert_eq!(spec.runtime.isolation, IsolationType::Container);
    assert_eq!(spec.broker_tools(), vec!["calc"]);
    assert_eq!(spec.permissions.network.outbound, vec!["api.openai.com"]);
    assert_eq!(spec.budget.unwrap().max_tool_calls, Some(5));

    let spec = compose.agents["plain"].to_agent_spec("plain").unwrap();
    assert_eq!(spec.runtime.base, "python:3.12-slim");
    assert_eq!(spec.runtime.isolation, IsolationType::Container);
    assert!(spec.volumes.is_empty());
}
