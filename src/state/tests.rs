use super::*;

#[test]
fn only_positive_i32_pids_are_signalled() {
    assert_eq!(signal_target(0), None);
    assert_eq!(
        signal_target(u32::MAX),
        None,
        "would be kill(-1): every process"
    );
    assert_eq!(
        signal_target(u32::MAX - 1),
        None,
        "would be a process group"
    );
    assert_eq!(signal_target(i32::MAX as u32 + 1), None);
    assert_eq!(signal_target(42).map(|p| p.as_raw()), Some(42));
}

#[test]
fn a_process_counts_as_running_even_when_another_user_owns_it() {
    assert!(is_running(std::process::id()));
    assert!(
        is_running(1),
        "init is root's: signal 0 is refused, not ESRCH"
    );
    assert!(!is_running(0));
    assert!(!is_running(99_999_999));
}
