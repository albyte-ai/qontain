//! `qontain ps`: the agents running on this host.

mod common;

use common::{Sandbox, ok};

fn json(stdout: &str) -> serde_json::Value {
    serde_json::from_str(stdout).expect("stdout is JSON")
}

#[test]
fn with_nothing_running_ps_says_so() {
    let s = Sandbox::new();
    assert_eq!(ok(s.cmd().arg("ps")), "No running agents\n");
    assert_eq!(ok(s.cmd().args(["ps", "--all"])), "No agents\n");
    assert_eq!(
        json(&ok(s.cmd().args(["ps", "--json", "--all"]))),
        serde_json::json!([])
    );
}

#[test]
fn running_agents_are_listed_as_a_table_and_as_json() {
    let s = Sandbox::new();
    let stdout = ok(s.mock().arg("ps"));
    let mut lines = stdout.lines();
    let header = lines.next().unwrap();
    for column in ["ID", "NAME", "STATUS", "PORTS", "IMAGE"] {
        assert!(header.contains(column), "{header}");
    }
    let row = lines.next().unwrap();
    for cell in [
        "a1b2c3d4e5f6 ",
        "mock-researcher",
        "running",
        "8080:8080",
        "researcher:v1",
    ] {
        assert!(row.contains(cell), "{cell}: {row}");
    }

    let agents = json(&ok(s.mock().args(["ps", "--json"])));
    assert_eq!(agents[0]["name"], "mock-researcher");
    assert_eq!(agents[0]["status"], "running");
    assert_eq!(agents[0]["ports"][0]["host_port"], 8080);
}
