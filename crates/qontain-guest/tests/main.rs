//! The helper binary end to end, as far as an unprivileged host allows:
//! without root the agent cannot be started as another user. The relays
//! need a guest's vsock and are covered by scripts/microvm-e2e.sh.

use std::process::{Command, Output};

fn guest(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_qontain-guest"))
        .args(args)
        .output()
        .unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn is_root() -> bool {
    let dir = tempfile::tempdir().unwrap();
    std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(dir.path()).unwrap()) == 0
}

#[test]
fn a_bad_command_line_exits_2_with_the_reason() {
    let output = guest(&["--user", "0:0", "--exec", "/bin/true"]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        stderr(&output),
        "qontain-guest: the agent cannot run as root\n"
    );
}

#[test]
fn a_volume_that_cannot_be_mounted_stops_before_the_agent_runs() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("ran");
    let mount = format!("missing-tag:{}", dir.path().join("vol").display());
    let script = format!("touch {}", marker.display());
    let output = guest(&["--mount", &mount, "--exec", "/bin/sh", "-c", &script]);
    assert_eq!(output.status.code(), Some(125));
    assert!(
        stderr(&output).starts_with("qontain-guest: cannot mount volume missing-tag at "),
        "{}",
        stderr(&output)
    );
    assert!(!marker.exists());
}

#[test]
fn the_agent_is_not_run_when_its_identity_cannot_be_taken() {
    if is_root() {
        return;
    }
    let output = guest(&["--exec", "/bin/true"]);
    assert_eq!(output.status.code(), Some(127));
    assert!(
        stderr(&output).starts_with("qontain-guest: cannot run \"/bin/true\" as 1000:1000: "),
        "{}",
        stderr(&output)
    );
}
