use super::{last_lines, last_lines_and_end};

#[test]
fn the_end_is_where_the_lines_were_read_up_to() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("f");
    std::fs::write(&path, "a\nb\n").unwrap();
    assert_eq!(
        last_lines_and_end(&path, 1, u64::MAX).unwrap(),
        (vec!["b".to_string()], 4)
    );
    assert_eq!(last_lines_and_end(&path, 0, u64::MAX).unwrap().1, 4);
}

#[test]
fn returns_the_last_lines_oldest_first() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("f");
    let body: String = (0..10_000).map(|i| format!("line {i}\n")).collect();
    std::fs::write(&path, body).unwrap();
    assert_eq!(
        last_lines(&path, 2, u64::MAX).unwrap(),
        ["line 9998", "line 9999"]
    );
    assert_eq!(last_lines(&path, 20_000, u64::MAX).unwrap().len(), 10_000);
    assert!(last_lines(&path, 0, u64::MAX).unwrap().is_empty());
}

#[test]
fn handles_missing_trailing_newline_and_byte_caps() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("f");
    std::fs::write(&path, "a\nb\nc").unwrap();
    assert_eq!(last_lines(&path, 2, u64::MAX).unwrap(), ["b", "c"]);
    assert_eq!(last_lines(&path, 5, u64::MAX).unwrap(), ["a", "b", "c"]);
    // The line at the byte cap may be partial, so it is dropped.
    assert_eq!(last_lines(&path, 5, 3).unwrap(), ["c"]);
}
