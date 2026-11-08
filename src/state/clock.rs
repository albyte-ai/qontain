//! UTC calendar dates and timestamps, without a date library.

/// Seconds since the Unix epoch.
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The UTC (year, month, day) of `secs` since the epoch.
pub fn utc_date(secs: u64) -> (i64, u32, u32) {
    // civil_from_days, from Howard Hinnant's date algorithms.
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// `YYYYMMDDTHHMMSSZ` in UTC.
pub fn basic_timestamp(secs: u64) -> String {
    let (y, m, d) = utc_date(secs);
    let t = secs % 86_400;
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        t / 3600,
        t / 60 % 60,
        t % 60
    )
}

#[cfg(test)]
mod tests {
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
}
