use super::*;

#[test]
fn the_macos_vmm_sandbox_is_on_unless_set_to_0() {
    assert!(sandbox_setting(None));
    assert!(sandbox_setting(Some("1".into())));
    assert!(sandbox_setting(Some(String::new())));
    assert!(!sandbox_setting(Some("0".into())));
}

#[test]
fn the_sandbox_profile_confines_writes_and_networking() {
    let profile = sandbox_profile(&["/tmp/root fs".into(), "/Users/a/\"q\"".into()]);
    assert!(profile.starts_with("(version 1)\n(allow default)\n"));
    assert!(profile.contains("(deny network-outbound (remote ip))"));
    assert!(profile.contains("(deny process-exec)"));
    assert!(profile.contains("(deny file-write*)"));
    assert!(profile.contains("(subpath \"/tmp/root fs\")"));
    assert!(
        profile.contains(r#"(subpath "/Users/a/\"q\"")"#),
        "{profile}"
    );
}
