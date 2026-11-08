use std::process::Command;

fn qontain(home: &std::path::Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_qontain"));
    cmd.env("HOME", home).env("QONTAIN_MOCK_RUNTIME", "1");
    cmd
}

fn run(cmd: &mut Command) -> (bool, String) {
    let out = cmd.output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

#[test]
fn build_lists_the_image_and_push_pull_report_registry_errors() {
    let home = tempfile::tempdir().unwrap();
    let context = tempfile::tempdir().unwrap();
    let file = context.path().join("Qontainfile.yaml");
    std::fs::write(
        &file,
        "name: imaged\nversion: \"2.0\"\nruntime:\n  base: python:3.12-slim\nmodel: none\nentrypoint: agent.py\n",
    )
    .unwrap();
    std::fs::write(context.path().join("agent.py"), "#!/usr/bin/env python3\n").unwrap();

    let (ok, text) = run(qontain(home.path()).args(["images"]));
    assert!(ok, "{text}");
    assert!(!text.contains("imaged"), "{text}");

    let (ok, text) = run(qontain(home.path()).arg("build").arg("--file").arg(&file));
    assert!(ok, "{text}");
    assert!(
        text.contains("Successfully built image: imaged:2.0 (sha256:"),
        "{text}"
    );

    let (ok, text) = run(qontain(home.path()).args(["images"]));
    assert!(ok, "{text}");
    assert!(
        text.contains("registry-1.docker.io/library/imaged:2.0"),
        "{text}"
    );

    // Nothing listens on port 1: both get as far as contacting that
    // registry, and say so.
    let (ok, text) =
        run(qontain(home.path()).args(["push", "imaged:2.0", "localhost:1/team/imaged:2.0"]));
    assert!(!ok, "{text}");
    assert!(
        text.contains("localhost:1"),
        "push names the registry: {text}"
    );
    let (ok, text) = run(qontain(home.path()).args(["pull", "localhost:1/team/imaged:2.0"]));
    assert!(!ok, "{text}");
    assert!(
        text.contains("localhost:1"),
        "pull names the registry: {text}"
    );

    let (ok, text) = run(qontain(home.path()).args(["push", "never-built:1"]));
    assert!(!ok);
    assert!(text.contains("no local image never-built:1"), "{text}");
}

#[test]
fn running_an_image_grants_its_hosts_and_tools_only_when_accepted() {
    let home = tempfile::tempdir().unwrap();
    let context = tempfile::tempdir().unwrap();
    let file = context.path().join("Qontainfile.yaml");
    std::fs::write(
        &file,
        "name: asking\nversion: \"1.0\"\nruntime:\n  base: python:3.12-slim\nmodel: none\n\
         tools: [search]\npermissions:\n  network:\n    outbound: [api.anthropic.com]\n\
         budget:\n  max_cost_usd: 2.5\nentrypoint: agent.py\n",
    )
    .unwrap();
    std::fs::write(context.path().join("agent.py"), "#!/usr/bin/env python3\n").unwrap();
    let (ok, text) = run(qontain(home.path()).arg("build").arg("--file").arg(&file));
    assert!(ok, "{text}");

    let (ok, text) = run(qontain(home.path()).args(["run", "--name", "asker", "asking:1.0"]));
    assert!(!ok, "{text}");
    for needle in [
        "outbound hosts [api.anthropic.com]",
        "tools [search]",
        "max_cost_usd=2.5",
        "--accept-image-policy",
    ] {
        assert!(text.contains(needle), "{needle}: {text}");
    }

    let (ok, text) = run(qontain(home.path()).args([
        "run",
        "--name",
        "asker",
        "--accept-image-policy",
        "asking:1.0",
    ]));
    assert!(ok, "{text}");
    assert!(
        text.contains("Image policy (accepted): outbound hosts [api.anthropic.com]"),
        "{text}"
    );

    // The operator's own Qontainfile needs no grant.
    let (ok, text) = run(qontain(home.path())
        .args(["run", "--name", "own"])
        .arg("--file")
        .arg(&file));
    assert!(ok, "{text}");
}
