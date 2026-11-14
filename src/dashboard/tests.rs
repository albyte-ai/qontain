#[test]
fn only_our_own_processes_are_trusted_with_the_token() {
    assert!(super::owned_by_current_user(std::process::id()));
    assert!(!super::owned_by_current_user(0));
    assert!(!super::owned_by_current_user(u32::MAX));
    #[cfg(target_os = "linux")]
    if !nix::unistd::geteuid().is_root() {
        assert!(!super::owned_by_current_user(1), "init belongs to root");
    }
}
