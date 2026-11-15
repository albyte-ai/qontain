use super::*;
use rstest::rstest;

fn is_root() -> bool {
    // SAFETY: geteuid(2) takes no arguments and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

fn sh(script: &str) -> Command {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", script]);
    command
}

/// The agent never starts with the guest helper's privileges, and cannot
/// regain them: if they cannot be dropped, it does not run at all.
#[test]
fn the_agent_runs_without_groups_as_its_ids_or_not_at_all() {
    let check = [
        "/bin/sh".to_string(),
        "-c".into(),
        "test \"$(id -u):$(id -g)\" = 1000:1000 && test \"$(id -G)\" = 1000 \
         && grep -q '^NoNewPrivs:[[:space:]]*1$' /proc/self/status"
            .into(),
    ];
    let code = run_agent(
        &check,
        AgentIds {
            uid: 1000,
            gid: 1000,
        },
    );
    if is_root() {
        assert_eq!(code, 0, "agent kept root's identity or groups");
    } else {
        assert_eq!(code, CANNOT_RUN_STATUS, "ran without dropping privileges");
    }
}

#[test]
fn dropping_privileges_without_the_right_to_is_refused() {
    if is_root() {
        return;
    }
    // no_new_privs is per thread, so only this short-lived thread gets it.
    let dropped = std::thread::spawn(|| {
        drop_privileges(AgentIds {
            uid: 1000,
            gid: 1000,
        })
    })
    .join()
    .unwrap();
    assert_eq!(dropped.unwrap_err().raw_os_error(), Some(libc::EPERM));
}

#[rstest]
#[case::exit_code("exit 3", 3)]
#[case::success("true", 0)]
#[case::killed_by_sigterm("kill -TERM $$", SIGNAL_STATUS_BASE + libc::SIGTERM)]
fn the_exit_status_is_reported_as_a_shell_would(#[case] script: &str, #[case] expected: i32) {
    assert_eq!(exit_status(sh(script).status()), expected);
}

#[test]
fn an_unreadable_exit_status_is_reported_as_failure() {
    assert_eq!(exit_status(Err(io::Error::other("ECHILD"))), UNKNOWN_STATUS);
}

#[test]
fn stop_signals_are_forwarded_to_the_agent_once_it_runs() {
    CHILD.store(0, Ordering::Relaxed);
    forward(libc::SIGTERM);
    let mut child = sh("sleep 60").spawn().unwrap();
    CHILD.store(child.id() as i32, Ordering::Relaxed);
    forward(libc::SIGTERM);
    let status = child.wait().unwrap();
    CHILD.store(0, Ordering::Relaxed);
    assert_eq!(status.signal(), Some(libc::SIGTERM));
}

#[test]
fn preparing_forwarding_blocks_the_stop_signals_on_this_thread() {
    std::thread::spawn(|| {
        prepare_signal_forwarding();
        // SAFETY: a null new mask only reads the current one into `mask`,
        // a valid sigset_t.
        let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut mask) };
        for signal in STOP_SIGNALS {
            // SAFETY: `mask` is an initialised sigset_t.
            assert_eq!(unsafe { libc::sigismember(&mask, signal) }, 1, "{signal}");
            // SAFETY: restores the default disposition, so the test binary
            // still stops on Ctrl-C.
            unsafe { libc::signal(signal, libc::SIG_DFL) };
        }
    })
    .join()
    .unwrap();
}
