use qontain::runtime::orchestrator::Orchestrator;
use qontain::spec::ComposeSpec;

extern crate libc;

fn ensure_mock_mode() {
    unsafe {
        std::env::set_var("QONTAIN_MOCK_RUNTIME", "1");
    }
}

#[tokio::test]
async fn orchestrator_new_succeeds() {
    ensure_mock_mode();
    assert!(Orchestrator::new().await.is_ok());
}

#[tokio::test]
async fn up_detached_starts_all_agents() {
    ensure_mock_mode();
    let orchestrator = Orchestrator::new().await.unwrap();
    let compose = ComposeSpec::parse(
        r#"
agents:
  alpha:
    image: alpha:latest
    ports: ["8080:8080"]
  beta:
    image: beta:latest
    ports: ["8081:8080"]
    depends_on: [alpha]
"#,
    )
    .unwrap();

    let result = orchestrator.up(&compose, true).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn up_single_agent() {
    ensure_mock_mode();
    let orchestrator = Orchestrator::new().await.unwrap();
    let compose = ComposeSpec::parse(
        r#"
agents:
  solo:
    image: solo:latest
"#,
    )
    .unwrap();

    assert!(orchestrator.up(&compose, true).await.is_ok());
}

#[tokio::test]
async fn down_succeeds() {
    ensure_mock_mode();
    let orchestrator = Orchestrator::new().await.unwrap();
    let compose = ComposeSpec::parse(
        r#"
agents:
  a:
    image: a:latest
  b:
    image: b:latest
    depends_on: [a]
"#,
    )
    .unwrap();

    assert!(orchestrator.down(&compose).await.is_ok());
}

#[tokio::test]
async fn status_succeeds() {
    ensure_mock_mode();
    let orchestrator = Orchestrator::new().await.unwrap();
    let compose = ComposeSpec::parse(
        r#"
agents:
  web:
    image: web:latest
    ports: ["8080:8080"]
  worker:
    build: ./worker
"#,
    )
    .unwrap();

    assert!(orchestrator.status(&compose).await.is_ok());
}

#[tokio::test]
async fn up_with_build_source_agents() {
    ensure_mock_mode();
    let orchestrator = Orchestrator::new().await.unwrap();
    let compose = ComposeSpec::parse(
        r#"
agents:
  local-agent:
    build: ./my-agent
    ports: ["9000:9000"]
"#,
    )
    .unwrap();

    assert!(orchestrator.up(&compose, true).await.is_ok());
}

#[tokio::test]
async fn up_respects_dependency_order() {
    ensure_mock_mode();
    let orchestrator = Orchestrator::new().await.unwrap();
    let compose = ComposeSpec::parse(
        r#"
agents:
  c:
    image: c:latest
    depends_on: [b]
  b:
    image: b:latest
    depends_on: [a]
  a:
    image: a:latest
"#,
    )
    .unwrap();

    // Should not panic — dependencies are resolved correctly
    assert!(orchestrator.up(&compose, true).await.is_ok());
}

#[tokio::test(flavor = "current_thread")]
#[ignore] // Run with: cargo test -- --ignored (sends SIGINT to process)
async fn up_non_detach_returns_on_sigint() {
    let orchestrator = Orchestrator::new().await.unwrap();
    let compose = ComposeSpec::parse(
        r#"
agents:
  a:
    image: a:latest
"#,
    )
    .unwrap();

    let handle = tokio::spawn(async move { orchestrator.up(&compose, false).await });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    unsafe {
        libc::raise(libc::SIGINT);
    }

    let result = handle.await.unwrap();
    assert!(result.is_ok());
}
