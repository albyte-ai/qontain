//! `qontain top`: per-agent usage and budget left.

mod common;

use common::{COMPOSE_FILE, Sandbox, fails, ok};

const RESEARCHER_USAGE: &str = r#"{"agents":{"researcher":{"prompt_tokens":600,"completion_tokens":400,"cost_usd":0.25,"requests":3,"bytes_in":1000,"bytes_out":500,"tool_calls":4}}}"#;

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn an_invalid_or_missing_compose_file_is_an_error() {
    let s = Sandbox::new();
    s.write(
        "bad.yaml",
        "agents:\n  a:\n    image: a:1\n    budjet: {}\n",
    );
    let stderr = fails(s.cmd().args(["top", "--file", "bad.yaml"]));
    assert!(stderr.contains("budjet"), "{stderr}");
    let stderr = fails(s.cmd().args(["top", "--file", "missing.yaml"]));
    assert!(stderr.contains("No such file"), "{stderr}");
    s.write(COMPOSE_FILE, "agents: {}\n");
    let stderr = fails(s.cmd().arg("top"));
    assert!(
        stderr.contains(COMPOSE_FILE),
        "the default file is checked too: {stderr}"
    );
}

#[test]
fn without_a_compose_file_top_shows_the_registered_agents() {
    let s = Sandbox::new();
    assert!(ok(s.cmd().arg("top")).contains("(no agents)"));
    s.register_agent("solo", 1, "0");
    let stdout = ok(s.cmd().arg("top"));
    assert!(stdout.contains("solo"), "{stdout}");
}

#[test]
fn the_budget_left_is_shown_per_limit_and_unlimited_without_one() {
    let s = Sandbox::new();
    s.write_state("usage.json", RESEARCHER_USAGE);
    s.write(
        COMPOSE_FILE,
        "agents:\n  researcher:\n    image: researcher:latest\n    budget:\n      max_tokens: 5000\n      max_cost_usd: 1.00\n      max_tool_calls: 10\n  coder:\n    image: coder:latest\n",
    );
    let stdout = ok(s.cmd().arg("top"));
    let researcher = stdout
        .lines()
        .find(|l| l.starts_with("researcher"))
        .unwrap();
    for left in ["4000tok", "$0.75", "6tc"] {
        assert!(researcher.contains(left), "{left}: {researcher}");
    }
    let coder = stdout.lines().find(|l| l.starts_with("coder")).unwrap();
    assert!(coder.contains("unlimited"), "{coder}");
}

#[test]
fn a_duration_budget_counts_down_from_the_agents_start() {
    let s = Sandbox::new();
    s.write_state("usage.json", RESEARCHER_USAGE);
    s.register_agent("researcher", 1, &(now_secs() - 100).to_string());
    s.write(
        COMPOSE_FILE,
        "agents:\n  researcher:\n    image: r:1\n    budget:\n      max_tokens: 5000\n      max_duration_secs: 3600\n",
    );
    let stdout = ok(s.cmd().arg("top"));
    let left: u64 = stdout
        .split("4000tok ")
        .nth(1)
        .and_then(|rest| rest.split('s').next())
        .and_then(|secs| secs.parse().ok())
        .unwrap_or_else(|| panic!("no tokens and seconds left: {stdout}"));
    assert!((3400..=3500).contains(&left), "about 3500s left: {stdout}");

    let rows: serde_json::Value =
        serde_json::from_str(&ok(s.cmd().args(["top", "--json"]))).unwrap();
    assert_eq!(rows[0]["agent"], "researcher");
    assert_eq!(rows[0]["total_tokens"], 1000);
    assert_eq!(rows[0]["remaining"]["tokens"], 4000);
    let left = rows[0]["remaining"]["duration_secs"].as_u64().unwrap();
    assert!((3400..=3500).contains(&left), "{left}");
}
