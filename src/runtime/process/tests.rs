use super::*;
use rstest::rstest;
use std::time::{Duration, Instant};

const DEADLINE: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(10);

fn sleeper() -> std::process::Child {
    std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap()
}

/// Wait until `pid` is a zombie: exited, not yet reaped.
#[cfg(target_os = "linux")]
fn wait_for_zombie(pid: u32) {
    let deadline = Instant::now() + DEADLINE;
    while proc_stat(pid).is_some_and(|s| s.state != 'Z') {
        assert!(Instant::now() < deadline, "child never exited");
        std::thread::sleep(POLL);
    }
}

#[rstest]
#[case::odd_command_name(
    "1234 (my (odd) cmd) S 1 1234 1234 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000 10",
    Some(ProcStat { state: 'S', start_time: 987654 })
)]
#[case::zombie(
    "7 (z) Z 1 7 7 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 42",
    Some(ProcStat { state: 'Z', start_time: 42 })
)]
#[case::no_command_name("garbage", None)]
#[case::nothing_after_the_name("1 (a)", None)]
#[case::too_few_fields("1 (a) S 1 2 3", None)]
#[case::start_time_not_a_number("1 (a) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 soon", None)]
fn stat_fields_are_counted_from_the_last_parenthesis(
    #[case] stat: &str,
    #[case] expected: Option<ProcStat>,
) {
    assert_eq!(parse_stat(stat), expected);
}

#[cfg(target_os = "linux")]
#[test]
fn a_zombie_is_not_alive_and_is_never_signalled() {
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let identity = ProcessIdentity::capture(child.id());
    wait_for_zombie(child.id());
    assert!(
        nix::sys::signal::kill(nix::unistd::Pid::from_raw(child.id() as i32), None).is_ok(),
        "an unreaped child still answers kill(pid, 0)"
    );
    assert!(!identity.is_alive());
    assert!(!identity.signal(Signal::SIGTERM));
    child.wait().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn a_reused_pid_is_not_the_agent() {
    let mut child = sleeper();
    let identity = ProcessIdentity::capture(child.id());
    assert!(identity.start_time.is_some());
    assert!(identity.is_alive());
    let impostor = ProcessIdentity {
        start_time: identity.start_time.map(|t| t + 1),
        ..identity
    };
    assert!(!impostor.is_alive());
    assert!(
        !impostor.signal(Signal::SIGKILL),
        "signalled a recycled pid"
    );
    assert!(
        child.try_wait().unwrap().is_none(),
        "the impostor check killed it"
    );
    assert!(identity.signal(Signal::SIGKILL));
    child.wait().unwrap();
}

#[test]
fn a_pid_recorded_without_a_start_time_is_alive_while_it_runs() {
    let mut child = sleeper();
    let identity = ProcessIdentity {
        pid: child.id(),
        start_time: None,
    };
    assert!(identity.is_alive());
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(!identity.is_alive(), "a reaped pid is gone");
}

#[test]
fn the_identity_comes_from_the_state_record() {
    let agent = crate::state::AgentState {
        pid: 41,
        pid_start_time: Some(7),
        ..Default::default()
    };
    assert_eq!(
        ProcessIdentity::from_state(&agent),
        ProcessIdentity {
            pid: 41,
            start_time: Some(7)
        }
    );
}

#[rstest]
#[case::zero(0)]
#[case::process_group(u32::MAX)]
#[case::negative_as_i32(u32::MAX - 1)]
fn pid_zero_and_group_pids_are_never_alive_or_signalled(#[case] pid: u32) {
    let identity = ProcessIdentity {
        pid,
        start_time: None,
    };
    assert!(!identity.is_alive());
    assert!(!identity.signal(Signal::SIGKILL));
}

#[rstest]
#[case::an_agent_cgroup("/sys/fs/cgroup/qontain/worker", true)]
#[case::the_root_itself("/sys/fs/cgroup/qontain", false)]
#[case::escaping_the_root("/sys/fs/cgroup/qontain/../system.slice", false)]
#[case::nested("/sys/fs/cgroup/qontain/a/b", false)]
#[case::elsewhere("/etc/passwd", false)]
#[case::relative("relative", false)]
fn only_qontain_cgroups_are_accepted_from_state(#[case] path: &str, #[case] accepted: bool) {
    let root = Path::new(cgroup::QONTAIN_CGROUP_ROOT);
    assert_eq!(
        cgroup::validate(path, root),
        accepted.then(|| PathBuf::from(path))
    );
}

#[rstest]
#[case::freeze(true, "1")]
#[case::thaw(false, "0")]
fn freezing_writes_cgroup_freeze(#[case] frozen: bool, #[case] written: &str) {
    let dir = tempfile::tempdir().unwrap();
    cgroup::freeze(dir.path(), frozen).unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.path().join(cgroup::FREEZE_FILE)).unwrap(),
        written
    );
}

#[test]
fn freezing_a_missing_cgroup_names_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let gone = dir.path().join("gone");
    let err = cgroup::freeze(&gone, true).unwrap_err().to_string();
    assert!(
        err.contains(&gone.join(cgroup::FREEZE_FILE).display().to_string()),
        "{err}"
    );
}

#[test]
fn kill_prefers_cgroup_kill() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        cgroup::kill(dir.path()),
        Some(cgroup::KillMethod::CgroupKill)
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join(cgroup::KILL_FILE)).unwrap(),
        "1"
    );
    assert_eq!(cgroup::kill(&dir.path().join("gone")), None);
}

#[test]
fn without_cgroup_kill_every_member_is_killed() {
    let dir = tempfile::tempdir().unwrap();
    // A directory cannot be written as a file, as on kernels before 5.14,
    // which have no cgroup.kill.
    std::fs::create_dir(dir.path().join(cgroup::KILL_FILE)).unwrap();
    let mut member = sleeper();
    std::fs::write(
        dir.path().join(cgroup::PROCS_FILE),
        format!("{}\nnot-a-pid\n0\n", member.id()),
    )
    .unwrap();
    assert_eq!(
        cgroup::kill(dir.path()),
        Some(cgroup::KillMethod::EachMember)
    );
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(member.wait().unwrap().signal(), Some(libc::SIGKILL));
}
