//! The command tree, `qontain init` and the output conventions every
//! command shares. Help text is snapshotted in tests/snapshots: after an
//! intended change, review the diff with `cargo insta review` and commit it.

mod common;

use common::{Sandbox, fails, ok, usage_error};

const SUBCOMMANDS: &[&[&str]] = &[
    &[],
    &["build"],
    &["push"],
    &["pull"],
    &["images"],
    &["run"],
    &["compose"],
    &["compose", "up"],
    &["compose", "down"],
    &["compose", "status"],
    &["compose", "replay"],
    &["ps"],
    &["logs"],
    &["inspect"],
    &["stop"],
    &["events"],
    &["top"],
    &["broker"],
    &["kill-all"],
    &["dashboard"],
    &["doctor"],
    &["init"],
];

#[test]
fn every_command_has_the_reviewed_help_text() {
    let s = Sandbox::new();
    for sub in SUBCOMMANDS {
        let name = if sub.is_empty() {
            "help".to_string()
        } else {
            format!("help_{}", sub.join("_").replace('-', "_"))
        };
        insta::assert_snapshot!(name, ok(s.cmd().args(*sub).arg("--help")));
    }
}

#[test]
fn version_prints_the_crate_version() {
    let s = Sandbox::new();
    assert_eq!(
        ok(s.cmd().arg("--version")),
        format!("qontain {}\n", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn no_command_or_an_unknown_one_is_a_usage_error() {
    let s = Sandbox::new();
    assert!(usage_error(&mut s.cmd()).contains("Usage: qontain"));
    assert!(usage_error(s.cmd().arg("nonexistent")).contains("unrecognized subcommand"));
}

#[test]
fn init_writes_the_example_qontainfile() {
    let s = Sandbox::new();
    let stdout = ok(s.cmd().arg("init"));
    assert!(stdout.contains("Created Qontainfile.yaml"), "{stdout}");
    let written = std::fs::read_to_string(s.dir.path().join("Qontainfile.yaml")).unwrap();
    assert_eq!(
        written,
        include_str!("../examples/Qontainfile.yaml"),
        "the template is written unchanged"
    );
    qontain::spec::AgentSpec::parse(&written).expect("the template is a valid Qontainfile");
}

#[test]
fn init_leaves_an_existing_qontainfile_alone() {
    let s = Sandbox::new();
    let path = s.write("Qontainfile.yaml", "existing");
    let stderr = fails(s.cmd().arg("init"));
    assert!(
        stderr.contains("Qontainfile.yaml already exists"),
        "{stderr}"
    );
    assert_eq!(std::fs::read_to_string(path).unwrap(), "existing");
}

#[test]
fn init_does_not_write_through_a_dangling_symlink() {
    let s = Sandbox::new();
    let target = s.dir.path().join("elsewhere.yaml");
    std::os::unix::fs::symlink(&target, s.dir.path().join("Qontainfile.yaml")).unwrap();
    let stderr = fails(s.cmd().arg("init"));
    assert!(stderr.contains("already exists"), "{stderr}");
    assert!(!target.exists());
}

#[test]
fn json_output_is_not_mixed_with_logs() {
    let s = Sandbox::new();
    let stdout = ok(s.mock().env("RUST_LOG", "trace").args(["ps", "--json"]));
    serde_json::from_str::<serde_json::Value>(&stdout).expect("stdout is only JSON");
}
