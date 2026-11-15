use super::sanitize;

#[test]
fn escapes_terminal_controls() {
    assert_eq!(sanitize("plain"), "plain");
    assert_eq!(sanitize("a\x1b[2Jb"), "a\\u{1b}[2Jb");
    assert_eq!(sanitize("x\ry\n"), "x\\u{d}y\\u{a}");
    assert_eq!(sanitize("\u{202E}txt"), "\\u{202e}txt");
    assert_eq!(sanitize("héllo\tworld"), "héllo\tworld");
}
