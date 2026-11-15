//! `qontain images`, `push` and `pull`: the local agent image store and
//! the registries it is exchanged with.

mod common;

use common::{AGENT, Sandbox, fails, ok};

#[test]
fn images_lists_what_was_built_as_text_and_json() {
    let s = Sandbox::new();
    assert_eq!(ok(s.cmd().arg("images")).lines().count(), 1, "header only");
    s.write("Qontainfile.yaml", AGENT);
    ok(s.mock().arg("build"));

    let stdout = ok(s.cmd().arg("images"));
    assert!(
        stdout.contains("registry-1.docker.io/library/test-agent:1.0"),
        "{stdout}"
    );

    let images: serde_json::Value =
        serde_json::from_str(&ok(s.cmd().args(["images", "--json"]))).unwrap();
    assert_eq!(
        images[0]["reference"],
        "registry-1.docker.io/library/test-agent:1.0"
    );
    assert!(images[0]["digest"].as_str().unwrap().starts_with("sha256:"));
}

#[test]
fn push_and_pull_name_the_registry_they_could_not_reach() {
    let s = Sandbox::new();
    s.write("Qontainfile.yaml", AGENT);
    ok(s.mock().arg("build"));
    let stderr = fails(
        s.cmd()
            .args(["push", "test-agent:1.0", "localhost:1/team/agent:1.0"]),
    );
    assert!(stderr.contains("localhost:1"), "{stderr}");
    let stderr = fails(s.cmd().args(["pull", "localhost:1/team/agent:1.0"]));
    assert!(stderr.contains("localhost:1"), "{stderr}");
}

#[test]
fn pushing_an_image_that_was_never_built_says_so() {
    let s = Sandbox::new();
    let stderr = fails(s.cmd().args(["push", "never-built:1"]));
    assert!(stderr.contains("no local image never-built:1"), "{stderr}");
}
