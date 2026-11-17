use super::*;
use rstest::rstest;

/// How long an aborted task gets to be dropped.
const ABORT_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

#[rstest]
#[case::alive_resets_the_count(4, Ok(true), Some(0))]
#[case::a_failed_check_is_counted(0, Err(()), Some(1))]
#[case::the_last_failure_still_supervises(MAX_FAILED_CHECKS - 2, Err(()), Some(MAX_FAILED_CHECKS - 1))]
#[case::too_many_failures_give_up(MAX_FAILED_CHECKS - 1, Err(()), None)]
fn a_supervisor_keeps_going_until_its_checks_fail_too_often(
    #[case] failed_checks: u32,
    #[case] alive: std::result::Result<bool, ()>,
    #[case] continues_with: Option<u32>,
) {
    let alive = alive.map_err(|()| anyhow::anyhow!("state unreadable"));
    let failing = alive.is_err();
    match (after_check(failed_checks, alive), continues_with) {
        (
            Supervision::Continue {
                failed_checks,
                error,
            },
            Some(expected),
        ) => {
            assert_eq!(failed_checks, expected);
            assert_eq!(error.is_some(), failing, "the failure is reported");
        }
        (Supervision::GiveUp(e), None) => assert_eq!(e.to_string(), "state unreadable"),
        (other, expected) => panic!("{other:?}, expected to continue with {expected:?}"),
    }
}

#[test]
fn a_supervisor_stops_once_every_agent_has_exited() {
    assert!(matches!(after_check(3, Ok(false)), Supervision::AllExited));
}

fn compose(yaml: &str) -> ComposeSpec {
    ComposeSpec::parse(yaml).unwrap()
}

#[test]
fn only_agents_something_depends_on_are_waited_for() {
    let compose = compose(
        "agents:\n  a:\n    image: a\n  b:\n    image: b\n    depends_on: [a]\n  \
         c:\n    image: c\n    depends_on: [a, b]\n",
    );
    assert_eq!(depended_upon(&compose), HashSet::from(["a", "b"]));
}

#[test]
fn status_rows_mark_the_agents_the_runtime_lists_as_running() {
    let compose = compose(
        "agents:\n  up:\n    image: up:1\n    ports: [\"8080:80\", \"9090:90\"]\n  \
         down:\n    image: down:1\n",
    );
    let running = [AgentInstance {
        id: "id".into(),
        name: "up".into(),
        image: "up:1".into(),
        status: "running".into(),
        ports: vec![],
        started_at: String::new(),
    }];
    let rows = status_rows(&compose, &running);
    let row = |agent: &str| rows.iter().find(|r| r.agent == agent).unwrap().clone();
    assert_eq!(
        row("up"),
        StatusRow {
            agent: "up".into(),
            running: true,
            ports: "8080:80, 9090:90".into(),
            image: "up:1".into(),
        }
    );
    assert!(!row("down").running);
    assert_eq!(row("down").ports, "");
}

#[test]
fn a_spec_may_not_set_the_wire_key_qontain_hands_out() {
    let mut spec = AgentSpec::parse(
        "name: a\nversion: \"1\"\nruntime: {base: busybox}\nmodel: none\nentrypoint: a\n",
    )
    .unwrap();
    refuse_own_wire_key("a", &spec).unwrap();
    spec.env.insert(WIRE_KEY_ENV.into(), "forged".into());
    let err = refuse_own_wire_key("a", &spec).unwrap_err();
    assert!(err.to_string().contains("agent a"), "{err}");
}

#[tokio::test]
async fn dropping_a_launched_run_stops_its_budget_monitor() {
    let (alive, stopped) = tokio::sync::oneshot::channel::<()>();
    let monitor = tokio::spawn(async move {
        let _alive = alive;
        std::future::pending::<()>().await;
    });
    drop(Launched {
        session: None,
        monitor: Some(monitor),
    });
    let outcome = tokio::time::timeout(ABORT_DEADLINE, stopped).await;
    assert!(
        matches!(outcome, Ok(Err(_))),
        "the monitor is still running: {outcome:?}"
    );
}
