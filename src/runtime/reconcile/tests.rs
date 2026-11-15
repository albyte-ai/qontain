use super::*;
use rstest::rstest;

fn agent(name: &str, instance: &str) -> AgentState {
    crate::runtime::testing::trace_everything();
    AgentState {
        id: format!("{name}-id"),
        name: name.into(),
        instance_id: Some(instance.into()),
        ..Default::default()
    }
}

fn dead(name: &str, isolation: &str) -> AgentState {
    AgentState {
        isolation: isolation.into(),
        ..agent(name, "gone")
    }
}

fn live(names: &[&str]) -> Live {
    crate::runtime::testing::trace_everything();
    Live {
        names: names.iter().map(|n| n.to_string()).collect(),
        instances: HashSet::new(),
    }
}

#[test]
fn live_agents_and_claims_are_live() {
    let run = tempfile::tempdir().unwrap();
    let me = crate::runtime::process::ProcessIdentity::capture(std::process::id());
    let _claim = NameReservation::create(
        run.path(),
        &crate::spec::AgentName::parse("starting").unwrap(),
        &crate::runtime::names::Claim {
            pid: me.pid,
            start_time: me.start_time,
            instance_id: "i-starting".into(),
            attribution: None,
        },
    )
    .unwrap();
    let mut old = agent("old", "unused");
    old.instance_id = None;
    let live = Live::collect(&[agent("running", "i-running"), old], run.path());
    assert_eq!(
        live.names,
        HashSet::from(["running", "starting", "old"].map(String::from))
    );
    assert_eq!(
        live.instances,
        HashSet::from(["i-running", "i-starting"].map(String::from))
    );
}

#[rstest]
#[case::a_live_agents("live", false)]
#[case::a_dead_agents("dead", true)]
#[case::the_names_lock(".names.lock", false)]
#[case::the_claims(".names", false)]
fn only_run_dirs_no_live_agent_owns_are_stale(#[case] name: &str, #[case] stale: bool) {
    assert_eq!(live(&["live"]).is_stale_run_dir(name), stale);
}

#[rstest]
#[case::a_live_agents("live", false)]
#[case::a_live_agents_vmm("vm-live", false)]
#[case::a_live_agent_named_like_a_vmm("vm-x", false)]
#[case::a_dead_agents("dead", true)]
#[case::a_dead_agents_vmm("vm-dead", true)]
fn only_cgroups_of_agents_that_are_gone_are_stale(#[case] name: &str, #[case] stale: bool) {
    assert_eq!(live(&["live", "vm-x"]).is_stale_cgroup(name), stale);
}

#[rstest]
#[case::native("native", "dead", true)]
#[case::microvm("microvm", "dead", true)]
#[case::docker_has_none("docker", "dead", false)]
#[case::name_taken_by_a_live_agent("native", "live", false)]
fn a_dead_agents_veth_is_removed_unless_its_name_is_taken(
    #[case] isolation: &str,
    #[case] name: &str,
    #[case] removed: bool,
) {
    assert_eq!(
        live(&["live"]).owns_orphaned_veth(&dead(name, isolation)),
        removed
    );
}

#[test]
fn sweeping_removes_only_run_dirs_of_agents_that_are_gone() {
    let run = tempfile::tempdir().unwrap();
    for dir in ["live", "dead", ".names"] {
        std::fs::create_dir_all(run.path().join(dir)).unwrap();
    }
    std::fs::write(run.path().join(".names.lock"), "").unwrap();
    std::fs::write(run.path().join("a-file"), "").unwrap();
    let live = Live::collect(&[agent("live", "i")], run.path());
    assert_eq!(stale_run_dirs(run.path(), &live), [run.path().join("dead")]);

    sweep(run.path(), &live, &[dead("dead", "native")]);
    assert!(run.path().join("live").exists());
    assert!(!run.path().join("dead").exists());
    assert!(run.path().join(".names").exists());
    assert!(run.path().join("a-file").exists());
}

#[test]
fn a_missing_directory_has_nothing_to_sweep() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing");
    assert!(stale_run_dirs(&missing, &Live::default()).is_empty());
    assert!(stale_cgroups(&missing, &Live::default()).is_empty());
}

#[test]
fn cgroups_of_live_agents_and_their_vmms_are_kept() {
    let root = tempfile::tempdir().unwrap();
    for dir in ["live", "vm-live", "dead", "vm-dead"] {
        std::fs::create_dir_all(root.path().join(dir)).unwrap();
    }
    std::fs::create_dir_all(root.path().join("busy/child")).unwrap();
    let live = live(&["live"]);
    let mut stale = stale_cgroups(root.path(), &live);
    stale.sort();
    assert_eq!(
        stale,
        ["busy", "dead", "vm-dead"].map(|d| root.path().join(d))
    );
    sweep_cgroups(root.path(), &live);
    assert!(root.path().join("live").exists());
    assert!(root.path().join("vm-live").exists());
    assert!(!root.path().join("vm-dead").exists());
    assert!(
        root.path().join("busy").exists(),
        "a cgroup that is not empty stays"
    );
}
