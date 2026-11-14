//! `qontain build`: a Qontainfile becomes a local agent image without the
//! host access or secrets the file names.

mod common;

use common::{AGENT, Sandbox, fails, ok, run};

const SECRET: &str = "sk-ant-cli-secret-4be7a2";

/// Every file under `dir`, as (path, contents).
fn files(dir: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(files(&path));
        } else {
            found.push((path.display().to_string(), std::fs::read(&path).unwrap()));
        }
    }
    found
}

#[test]
fn a_missing_qontainfile_is_named_in_the_error() {
    let s = Sandbox::new();
    let stderr = fails(s.cmd().args(["build", "--file", "nonexistent.yaml"]));
    assert!(stderr.contains("nonexistent.yaml"), "{stderr}");
}

#[test]
fn the_image_is_tagged_name_version_unless_a_tag_is_given() {
    let s = Sandbox::new();
    s.write("Qontainfile.yaml", AGENT);
    let stdout = ok(s.mock().args(["build", "--file", "Qontainfile.yaml"]));
    assert!(
        stdout.contains("Successfully built image: test-agent:1.0 (sha256:"),
        "{stdout}"
    );

    let stdout = ok(s.mock().args(["build", "--tag", "custom:v99"]));
    assert!(
        stdout.contains("Successfully built image: custom:v99 (sha256:"),
        "{stdout}"
    );
}

#[test]
fn a_bad_tag_is_refused_before_anything_is_pulled() {
    let s = Sandbox::new();
    s.write("Qontainfile.yaml", AGENT);
    let stderr = fails(s.cmd().args(["build", "--tag", "bad tag:1"]));
    assert!(stderr.contains("tag bad tag:1"), "{stderr}");
}

#[test]
fn secret_env_is_refused_and_host_mounts_are_not_stored() {
    let s = Sandbox::new();
    s.write(
        "Qontainfile.yaml",
        &format!("{AGENT}env:\n  ANTHROPIC_API_KEY: sk-ant-x\n"),
    );
    let stderr = fails(s.mock().arg("build"));
    assert!(
        stderr.contains("ANTHROPIC_API_KEY looks like a secret"),
        "{stderr}"
    );

    s.write(
        "Qontainfile.yaml",
        &format!("{AGENT}volumes: [\"/etc:/host-etc:ro\"]\n"),
    );
    let (out, _, stderr) = run(s.mock().arg("build"));
    assert!(out.status.success(), "{stderr}");
    assert!(
        stderr.contains("host volume /etc:/host-etc:ro is not stored"),
        "{stderr}"
    );
}

#[test]
fn built_images_carry_no_credentials() {
    let s = Sandbox::new();
    s.write(
        "Qontainfile.yaml",
        "name: cred-agent\nversion: \"1.0\"\nruntime:\n  base: python:3.12\nmodel: m\nentrypoint: agent.py\npermissions:\n  network:\n    outbound: [api.anthropic.com]\n    credentials:\n      api.anthropic.com: {header: x-api-key, from_env: QONTAIN_CLI_TEST_KEY}\n",
    );
    let (out, stdout, stderr) = run(s.mock().env("QONTAIN_CLI_TEST_KEY", SECRET).arg("build"));
    assert!(out.status.success(), "{stderr}");
    assert!(
        stderr.contains("credential for api.anthropic.com is not stored"),
        "{stderr}"
    );
    assert!(!stdout.contains(SECRET) && !stderr.contains(SECRET));

    let all = files(s.home.path());
    let image_configs: Vec<_> = all
        .iter()
        .filter(|(_, bytes)| String::from_utf8_lossy(bytes).contains("cred-agent"))
        .collect();
    assert!(!image_configs.is_empty(), "no image config found");
    for (path, bytes) in &all {
        let text = String::from_utf8_lossy(bytes);
        assert!(!text.contains(SECRET), "{path} contains the secret");
    }
    for (path, bytes) in image_configs {
        let text = String::from_utf8_lossy(bytes);
        assert!(!text.contains("QONTAIN_CLI_TEST_KEY"), "{path}: {text}");
        assert!(!text.contains("credentials"), "{path}: {text}");
    }
}
