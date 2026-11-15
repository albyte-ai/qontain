//! `qontain logs`: the output a detached agent wrote to its log.

mod common;

use common::{Sandbox, fails, ok, usage_error};
use std::io::{BufRead, Write};
use std::path::PathBuf;

fn seed_log(s: &Sandbox, name: &str, content: &str) -> PathBuf {
    s.write_state(&format!("logs/run-{name}.log"), content)
}

#[test]
fn logs_needs_an_agent() {
    let s = Sandbox::new();
    assert!(usage_error(s.cmd().arg("logs")).contains("<AGENT>"));
}

#[test]
fn without_a_log_the_error_says_which_agents_keep_one() {
    let s = Sandbox::new();
    let stderr = fails(s.cmd().args(["logs", "some-agent"]));
    assert!(stderr.contains("qontain run -d"), "{stderr}");
}

#[test]
fn a_name_that_is_not_an_agent_name_is_refused_before_any_path_is_built() {
    let s = Sandbox::new();
    let stderr = fails(s.cmd().args(["logs", "../../etc/passwd"]));
    assert!(stderr.contains("invalid agent name"), "{stderr}");
}

#[test]
fn logs_prints_the_last_lines_with_control_characters_escaped() {
    let s = Sandbox::new();
    let body: String = (1..=500).map(|i| format!("line {i}\n")).collect();
    seed_log(&s, "worker", &format!("{body}evil \x1b[2J done\n"));
    let stdout = ok(s.cmd().args(["logs", "--tail", "3", "worker"]));
    assert_eq!(
        stdout.lines().collect::<Vec<_>>(),
        ["line 499", "line 500", "evil \\u{1b}[2J done"]
    );
    let stdout = ok(s.cmd().args(["logs", "worker"]));
    assert_eq!(stdout.lines().count(), 100, "default tail");
}

#[test]
fn bad_logs_flags_are_usage_errors() {
    let s = Sandbox::new();
    seed_log(&s, "worker", "line\n");
    for args in [
        &["logs", "--tail", "-1", "worker"][..],
        &["logs", "--ports-only", "worker"],
        &["logs", "-f", "worker"],
    ] {
        usage_error(s.cmd().args(args));
    }
}

#[test]
fn a_line_still_being_written_is_shown_without_follow() {
    let s = Sandbox::new();
    seed_log(&s, "worker", "done\npart");
    assert_eq!(ok(s.cmd().args(["logs", "worker"])), "done\npart\n");
}

#[test]
fn follow_prints_a_line_being_written_whole_once_it_ends() {
    let s = Sandbox::new();
    let path = seed_log(&s, "worker", "before\npart");
    let mut child = s
        .cmd()
        .args(["logs", "--follow", "worker"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
    assert_eq!(lines.next().unwrap().unwrap(), "before");
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    writeln!(file, "ial").unwrap();
    assert_eq!(lines.next().unwrap().unwrap(), "partial");
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn follow_prints_lines_appended_after_the_tail() {
    let s = Sandbox::new();
    let path = seed_log(&s, "worker", "before\n");
    let mut child = s
        .cmd()
        .args(["logs", "--follow", "worker"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
    assert_eq!(lines.next().unwrap().unwrap(), "before");
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    writeln!(file, "after").unwrap();
    assert_eq!(lines.next().unwrap().unwrap(), "after");
    child.kill().unwrap();
    child.wait().unwrap();
}
