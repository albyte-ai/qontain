use super::*;

fn agent(id: &str, ports: &[(u16, u16)]) -> AgentInstance {
    AgentInstance {
        id: id.into(),
        name: "my-agent".into(),
        image: "agent:v1".into(),
        status: "running".into(),
        ports: ports.iter().copied().map(PortInfo::tcp).collect(),
        started_at: "2026-01-01".into(),
    }
}

#[test]
fn ports_are_listed_host_to_container() {
    assert_eq!(ports_display(&[]), "");
    assert_eq!(
        ports_display(&agent("a", &[(8080, 80), (9090, 90)]).ports),
        "8080:80, 9090:90"
    );
}

#[test]
fn rows_line_up_under_the_header_with_a_short_id() {
    let header = table_header();
    for column in ["ID", "NAME", "STATUS", "PORTS", "IMAGE"] {
        assert!(header.contains(column), "{column}");
    }
    let row = table_row(&agent("abcdef1234567890", &[(8080, 80)]));
    assert!(row.starts_with("abcdef123456 "), "{row}");
    assert!(!row.contains("7890"), "{row}");
    for field in ["my-agent", "running", "8080:80", "agent:v1"] {
        assert!(row.contains(field), "{field}: {row}");
    }
    assert_eq!(header.find("NAME"), row.find("my-agent"));
    assert!(table_row(&agent("short", &[])).starts_with("short "));
}
