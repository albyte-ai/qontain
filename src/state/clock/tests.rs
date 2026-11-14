use super::*;

#[test]
fn dates_and_timestamps_are_utc() {
    assert_eq!(utc_date(0), (1970, 1, 1));
    assert_eq!(utc_date(951_782_400), (2000, 2, 29));
    assert_eq!(utc_date(1_440_938_160), (2015, 8, 30));
    assert_eq!(utc_date(1_798_761_599), (2026, 12, 31));
    assert_eq!(utc_date(1_798_761_600), (2027, 1, 1));
    assert_eq!(basic_timestamp(1_440_938_160), "20150830T123600Z");
    assert_eq!(basic_timestamp(86_399), "19700101T235959Z");
}
