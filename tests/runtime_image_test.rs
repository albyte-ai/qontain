use qontain::runtime::image::ImageBuilder;
use qontain::spec::AgentSpec;

fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .try_init();
}

// Set mock mode for all tests in this file (safe because test binary is
// single-purpose and we control the environment).
fn ensure_mock_mode() {
    unsafe {
        std::env::set_var("QONTAIN_MOCK_RUNTIME", "1");
    }
}

#[test]
fn image_builder_new_succeeds() {
    assert!(ImageBuilder::new().is_ok());
}

#[tokio::test]
async fn build_returns_valid_uuid_image_id() {
    ensure_mock_mode();
    let builder = ImageBuilder::new().unwrap();
    let spec = AgentSpec::parse(
        r#"
name: test-agent
version: "1.0"
runtime:
  base: python:3.12
model: test-model
entrypoint: agent.py
"#,
    )
    .unwrap();

    let id = builder.build(&spec, "test-agent:v1", false).await.unwrap();
    assert_eq!(id.len(), 36);
}

#[tokio::test]
async fn build_with_no_cache_succeeds() {
    ensure_mock_mode();
    let builder = ImageBuilder::new().unwrap();
    let spec = AgentSpec::parse(
        r#"
name: node-agent
version: "2.0"
runtime:
  base: node:20
model: gpt-4o
entrypoint: index.js
"#,
    )
    .unwrap();

    let id = builder.build(&spec, "node-agent:v2", true).await.unwrap();
    assert!(!id.is_empty());
}

#[tokio::test]
async fn build_produces_unique_ids() {
    ensure_mock_mode();
    let builder = ImageBuilder::new().unwrap();
    let spec = AgentSpec::parse(
        r#"
name: test-agent
version: "1.0"
runtime:
  base: python:3.12
model: test-model
entrypoint: agent.py
"#,
    )
    .unwrap();

    let id1 = builder.build(&spec, "img:v1", false).await.unwrap();
    let id2 = builder.build(&spec, "img:v1", false).await.unwrap();
    assert_ne!(id1, id2);
}

#[tokio::test]
async fn build_emits_tracing_info() {
    ensure_mock_mode();
    init_tracing();
    let builder = ImageBuilder::new().unwrap();
    let spec = AgentSpec::parse(
        r#"
name: traced-agent
version: "3.0"
runtime:
  base: rust:1.75
model: local-model
entrypoint: main.rs
"#,
    )
    .unwrap();

    let id = builder.build(&spec, "traced:v3", false).await.unwrap();
    assert!(!id.is_empty());
}
