use super::*;
use rstest::rstest;

#[rstest]
#[case::finite("1.5", 1.5)]
#[case::overflowed_sum("inf", f64::MAX)]
#[case::negative_infinity("-inf", 0.0)]
#[case::not_a_number("nan", 0.0)]
#[case::not_numeric("x", 0.0)]
fn reply_numbers_read_overflow_as_exhausted_and_garbage_as_zero(
    #[case] text: &str,
    #[case] value: f64,
) {
    assert_eq!(number(&["ok".into(), text.into()], 1), value);
}

#[test]
fn a_missing_reply_number_reads_as_zero() {
    assert_eq!(number(&["ok".into()], 1), 0.0);
}
