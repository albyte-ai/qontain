use super::{CHUNK_BYTES, last_lines, last_lines_and_end};
use rstest::rstest;

fn file_with(content: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("f");
    std::fs::write(&path, content).unwrap();
    (dir, path)
}

#[rstest]
#[case::last_of_several("a\nb\n", 1, u64::MAX, &["b"])]
#[case::fewer_than_asked("a\nb\nc", 5, u64::MAX, &["a", "b", "c"])]
#[case::with_an_unterminated_line("a\nb\nc", 2, u64::MAX, &["b", "c"])]
#[case::only_an_unterminated_line("abc", 2, u64::MAX, &["abc"])]
#[case::none_asked("a\nb\n", 0, u64::MAX, &[])]
#[case::a_line_cut_by_the_byte_cap_is_dropped("a\nb\nc", 5, 3, &["c"])]
#[case::one_line_longer_than_the_byte_cap("aaaaaaaa", 5, 3, &[])]
#[case::empty("", 3, u64::MAX, &[])]
fn last_lines_are_the_newest_oldest_first(
    #[case] content: &str,
    #[case] max: usize,
    #[case] max_bytes: u64,
    #[case] expected: &[&str],
) {
    let (_dir, path) = file_with(content);
    assert_eq!(last_lines(&path, max, max_bytes).unwrap(), expected);
}

#[test]
fn a_long_file_is_read_back_from_its_end() {
    let body: String = (0..10_000).map(|i| format!("line {i}\n")).collect();
    let (_dir, path) = file_with(&body);
    assert_eq!(
        last_lines(&path, 2, u64::MAX).unwrap(),
        ["line 9998", "line 9999"]
    );
    assert_eq!(last_lines(&path, 20_000, u64::MAX).unwrap().len(), 10_000);
}

#[test]
fn a_last_line_longer_than_one_read_is_returned_whole() {
    let long = "x".repeat(CHUNK_BYTES as usize + 1);
    let (_dir, path) = file_with(&format!("first\n{long}\n"));
    assert_eq!(last_lines(&path, 1, u64::MAX).unwrap(), [long]);
}

#[rstest]
#[case::terminated("a\nb\n", 1, &["b"], 4)]
#[case::none_asked("a\nb\n", 0, &[], 4)]
#[case::the_line_being_written_is_left_to_follow("a\nb", 5, &["a"], 2)]
#[case::only_a_line_being_written("ab", 5, &[], 0)]
fn following_starts_after_the_last_complete_line(
    #[case] content: &str,
    #[case] max: usize,
    #[case] lines: &[&str],
    #[case] end: u64,
) {
    let (_dir, path) = file_with(content);
    let (got, got_end) = last_lines_and_end(&path, max, u64::MAX).unwrap();
    assert_eq!(got, lines);
    assert_eq!(got_end, end);
}

#[test]
fn a_missing_file_is_an_error() {
    assert!(last_lines(std::path::Path::new("/nonexistent/f"), 1, u64::MAX).is_err());
}
