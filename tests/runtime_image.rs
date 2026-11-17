//! Base images and the local agent image store (`src/runtime/image.rs`).
//! HOME points at a temporary directory for this whole binary.

#[path = "common/registry.rs"]
mod registry;
#[path = "common/runtime.rs"]
mod runtime_fixtures;

use qontain::runtime::image::{ImageBuilder, agent_image_store, pull_base};
use qontain::spec::AgentSpec;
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
