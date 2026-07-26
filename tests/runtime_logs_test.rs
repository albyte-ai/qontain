use qontain::runtime::logs::{log_dir, log_path_for, read_logs};

/// Point HOME at a tempdir so tests don't touch the real ~/.qontain.
fn with_temp_home() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    unsafe {
        std::env::set_var("HOME", dir.path());
    }
    dir
}

#[test]
fn log_helpers_roundtrip() {
    let _home = with_temp_home();

    let dir = log_dir().unwrap();
    assert!(dir.ends_with(".qontain/logs"));
    assert!(dir.exists());

    let path = log_path_for("my-agent").unwrap();
    assert!(path.ends_with("my-agent.log"));

    // No file yet -> placeholder
    let lines = read_logs("my-agent", 10).unwrap();
    assert_eq!(lines, vec!["(no logs available)".to_string()]);

    // Write 5 lines, read them all back
    std::fs::write(&path, "l1\nl2\nl3\nl4\nl5\n").unwrap();
    let lines = read_logs("my-agent", 10).unwrap();
    assert_eq!(lines.len(), 5);
    assert_eq!(lines[0], "l1");

    // Tail smaller than file -> last N lines
    let lines = read_logs("my-agent", 2).unwrap();
    assert_eq!(lines, vec!["l4".to_string(), "l5".to_string()]);
}
