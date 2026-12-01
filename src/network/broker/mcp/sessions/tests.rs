use super::*;

const IDLE: Duration = Duration::from_secs(300);
const AGENT: &str = "researcher";
const SERVER: &str = "issues";

fn upstream(id: &str) -> Option<String> {
    Some(id.to_string())
}

#[test]
fn a_session_is_bound_to_the_agent_and_server_that_opened_it() {
    let sessions = Sessions::default();
    let id = sessions.open(AGENT, SERVER, upstream("up-1"), IDLE);

    assert!(id.starts_with("qms-"), "{id}");
    assert_eq!(id.len(), "qms-".len() + 32);
    assert_ne!(id, "up-1");
    assert_eq!(
        sessions.resolve(&id, AGENT, SERVER, IDLE),
        Some(Bound {
            id: id.clone(),
            upstream: upstream("up-1")
        })
    );
    assert_eq!(sessions.resolve(&id, "intruder", SERVER, IDLE), None);
    assert_eq!(sessions.resolve(&id, AGENT, "other-server", IDLE), None);
    assert_eq!(sessions.resolve("qms-unknown", AGENT, SERVER, IDLE), None);
    assert!(
        sessions.resolve(&id, AGENT, SERVER, IDLE).is_some(),
        "a refused use does not end the session"
    );
}

#[test]
fn every_session_gets_its_own_id() {
    let sessions = Sessions::default();
    let first = sessions.open(AGENT, SERVER, None, IDLE);
    let second = sessions.open(AGENT, SERVER, None, IDLE);
    assert_ne!(first, second);
    assert_eq!(
        sessions.resolve(&second, AGENT, SERVER, IDLE),
        Some(Bound {
            id: second.clone(),
            upstream: None
        })
    );
}

#[test]
fn an_ended_session_is_gone() {
    let sessions = Sessions::default();
    let id = sessions.open(AGENT, SERVER, upstream("up"), IDLE);
    sessions.end(&id);
    assert_eq!(sessions.resolve(&id, AGENT, SERVER, IDLE), None);
}

#[test]
fn a_session_idle_for_the_idle_limit_ends() {
    let sessions = Sessions::default();
    let start = Instant::now();
    let id = sessions.open_at(AGENT, SERVER, upstream("up"), IDLE, start);

    let used = start + IDLE - Duration::from_secs(1);
    assert!(
        sessions
            .resolve_at(&id, AGENT, SERVER, IDLE, used)
            .is_some()
    );
    assert!(
        sessions
            .resolve_at(
                &id,
                AGENT,
                SERVER,
                IDLE,
                used + IDLE - Duration::from_secs(1)
            )
            .is_some(),
        "using a session keeps it open"
    );
    let later = used + IDLE - Duration::from_secs(1) + IDLE;
    assert_eq!(sessions.resolve_at(&id, AGENT, SERVER, IDLE, later), None);
    assert_eq!(
        sessions.resolve_at(&id, AGENT, SERVER, IDLE, start),
        None,
        "an expired session is removed, not just refused"
    );
}

#[test]
fn opening_a_session_drops_the_idle_ones() {
    let sessions = Sessions::default();
    let start = Instant::now();
    let idle = sessions.open_at("other", SERVER, None, IDLE, start);
    sessions.open_at(AGENT, SERVER, None, IDLE, start + IDLE);
    assert!(sessions.by_id.lock().unwrap().get(&idle).is_none());
}

#[test]
fn an_agent_over_its_session_cap_loses_its_least_recently_used() {
    let sessions = Sessions::default();
    let start = Instant::now();
    let at = |s: u64| start + Duration::from_secs(s);
    let ids: Vec<String> = (0..MAX_SESSIONS_PER_AGENT as u64)
        .map(|s| sessions.open_at(AGENT, SERVER, None, IDLE, at(s)))
        .collect();
    let neighbour = sessions.open_at("neighbour", SERVER, None, IDLE, at(0));
    // The oldest is used again, so the second oldest is the least recent.
    assert!(
        sessions
            .resolve_at(&ids[0], AGENT, SERVER, IDLE, at(20))
            .is_some()
    );

    let newest = sessions.open_at(AGENT, SERVER, None, IDLE, at(21));

    let open = |id: &str| {
        sessions
            .resolve_at(id, AGENT, SERVER, IDLE, at(22))
            .is_some()
    };
    assert!(open(&newest));
    assert!(open(&ids[0]));
    assert!(!open(&ids[1]), "the least recently used was not ended");
    assert!(ids[2..].iter().all(|id| open(id)));
    assert!(
        sessions
            .resolve_at(&neighbour, "neighbour", SERVER, IDLE, at(22))
            .is_some(),
        "another agent's sessions do not count"
    );
}

#[test]
fn sessions_whose_lock_was_poisoned_keep_working() {
    let sessions = Sessions::default();
    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _held = sessions.by_id.lock().unwrap();
        panic!("a request handler panicked while holding the sessions");
    }));
    assert!(poisoned.is_err());

    let id = sessions.open(AGENT, SERVER, None, IDLE);
    assert!(sessions.resolve(&id, AGENT, SERVER, IDLE).is_some());
    sessions.end(&id);
    assert!(sessions.resolve(&id, AGENT, SERVER, IDLE).is_none());
}
