use super::*;
use crate::runtime::process::ProcessIdentity;
use rstest::rstest;
use std::time::Duration;

const BLOCKED_FOR: Duration = Duration::from_millis(200);
const DEADLINE: Duration = Duration::from_secs(5);

fn name(name: &str) -> AgentName {
    AgentName::parse(name).unwrap()
}

fn my_claim(instance_id: &str) -> Claim {
    crate::runtime::testing::trace_everything();
    let me = ProcessIdentity::capture(std::process::id());
    Claim {
        pid: me.pid,
        start_time: me.start_time,
        instance_id: instance_id.into(),
        attribution: Some("0.77.1.2".into()),
    }
}

#[test]
fn a_claim_lasts_while_its_reservation_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let reservation = NameReservation::create(dir.path(), &name("worker"), &my_claim("i")).unwrap();
    let claim = NameReservation::live_claim(dir.path(), "worker").unwrap();
    assert_eq!(claim.instance_id, "i");
    assert_eq!(claim.attribution.as_deref(), Some("0.77.1.2"));
    let claims = NameReservation::live_claims(dir.path());
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0].0, "worker");
    drop(reservation);
    assert!(NameReservation::live_claim(dir.path(), "worker").is_none());
    assert!(NameReservation::live_claims(dir.path()).is_empty());
}

#[test]
fn a_claim_whose_owner_died_is_void() {
    let dir = tempfile::tempdir().unwrap();
    let dead = Claim {
        pid: u32::MAX - 1,
        ..my_claim("i")
    };
    let _stale = NameReservation::create(dir.path(), &name("worker"), &dead).unwrap();
    assert!(NameReservation::live_claim(dir.path(), "worker").is_none());
    assert!(NameReservation::live_claims(dir.path()).is_empty());
}

#[test]
fn files_that_are_not_claims_are_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let claims = NameReservation::claims_dir(dir.path());
    std::fs::create_dir_all(&claims).unwrap();
    std::fs::write(claims.join("corrupt.json"), "{not json").unwrap();
    std::fs::write(claims.join("notes.txt"), "{}").unwrap();
    assert!(NameReservation::live_claim(dir.path(), "corrupt").is_none());
    assert!(NameReservation::live_claims(dir.path()).is_empty());
}

#[test]
fn a_claim_from_an_older_version_has_no_attribution() {
    let dir = tempfile::tempdir().unwrap();
    let claims = NameReservation::claims_dir(dir.path());
    std::fs::create_dir_all(&claims).unwrap();
    let me = ProcessIdentity::capture(std::process::id());
    std::fs::write(
        claims.join("old.json"),
        serde_json::json!({"pid": me.pid, "start_time": me.start_time, "instance_id": "o"})
            .to_string(),
    )
    .unwrap();
    let claim = NameReservation::live_claim(dir.path(), "old").unwrap();
    assert_eq!(claim.attribution, None);
}

#[test]
fn a_claim_cannot_be_recorded_where_no_directory_can_be_made() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, "").unwrap();
    let err = NameReservation::create(&file, &name("worker"), &my_claim("i")).unwrap_err();
    assert!(format!("{err:#}").contains("cannot create"), "{err:#}");
}

#[test]
fn a_claim_cannot_be_recorded_over_a_directory() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(NameReservation::claims_dir(dir.path()).join("worker.json")).unwrap();
    let err = NameReservation::create(dir.path(), &name("worker"), &my_claim("i")).unwrap_err();
    assert!(format!("{err:#}").contains("cannot write"), "{err:#}");
}

#[test]
fn the_lock_is_exclusive_across_open_files() {
    let dir = tempfile::tempdir().unwrap();
    let held = NamesLock::acquire(dir.path()).unwrap();
    let path = dir.path().to_path_buf();
    let (tx, rx) = std::sync::mpsc::channel();
    let waiter = std::thread::spawn(move || {
        let _second = NamesLock::acquire(&path).unwrap();
        tx.send(()).unwrap();
    });
    assert!(rx.recv_timeout(BLOCKED_FOR).is_err(), "taken while held");
    drop(held);
    rx.recv_timeout(DEADLINE).unwrap();
    waiter.join().unwrap();
}

#[rstest]
#[case::run_root_is_a_file(true, "cannot create")]
#[case::lock_path_is_a_directory(false, "cannot open")]
fn the_lock_names_what_it_cannot_take(#[case] run_root_is_a_file: bool, #[case] message: &str) {
    let dir = tempfile::tempdir().unwrap();
    let run_root = dir.path().join("run");
    if run_root_is_a_file {
        std::fs::write(&run_root, "").unwrap();
    } else {
        std::fs::create_dir_all(run_root.join(LOCK_FILE)).unwrap();
    }
    let err = NamesLock::acquire(&run_root).err().unwrap();
    assert!(format!("{err:#}").contains(message), "{err:#}");
}

#[rstest]
#[case::a_fresh_address("c", "0.77.9.9", None)]
#[case::its_own_address("a", "0.77.1.2", None)]
#[case::another_agents_address("c", "0.77.3.4", Some("agent b already uses"))]
fn attribution_collisions_with_other_agents_are_refused(
    #[case] agent: &str,
    #[case] addr: &str,
    #[case] refusal: Option<&str>,
) {
    let live = [("a", "0.77.1.2"), ("b", "0.77.3.4")];
    let result = ensure_unique_attribution(agent, addr, live);
    match refusal {
        None => result.unwrap(),
        Some(message) => {
            let err = result.unwrap_err().to_string();
            assert!(err.contains(message), "{err}");
        }
    }
}
