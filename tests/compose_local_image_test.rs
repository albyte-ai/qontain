//! Compose resolving an image built with `qontain build`. Its own test
//! binary, because it points HOME at a temporary image store.

use qontain::runtime::orchestrator::Orchestrator;
use qontain::spec::ComposeSpec;
use qontain::spec::agent::IsolationType;

#[test]
fn compose_starts_from_a_local_agent_image_and_applies_its_own_fields() {
    let home = tempfile::tempdir().unwrap();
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
        .env("HOME", home.path())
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

    // SAFETY: the only test in this binary, so no other thread reads HOME.
    unsafe { std::env::set_var("HOME", home.path()) };
    let compose = ComposeSpec::parse(
        "agents:\n  from-image:\n    image: imaged:2.0\n    budget: {max_tool_calls: 1}\n\
         \x20 overridden:\n    image: imaged:2.0\n    isolation: container\n    tools: [calc]\n\
         \x20   outbound: [api.openai.com]\n  plain:\n    image: python:3.12-slim\n",
    )
    .unwrap();

    let spec = Orchestrator::build_agent_spec("from-image", &compose.agents["from-image"]).unwrap();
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

    let spec = Orchestrator::build_agent_spec("overridden", &compose.agents["overridden"]).unwrap();
    assert_eq!(spec.runtime.isolation, IsolationType::Container);
    assert_eq!(spec.broker_tools(), vec!["calc"]);
    assert_eq!(spec.permissions.network.outbound, vec!["api.openai.com"]);
    assert_eq!(spec.budget.unwrap().max_tool_calls, Some(5));

    let spec = Orchestrator::build_agent_spec("plain", &compose.agents["plain"]).unwrap();
    assert_eq!(spec.runtime.base, "python:3.12-slim");
    assert_eq!(spec.runtime.isolation, IsolationType::Container);
    assert!(spec.volumes.is_empty());
}
