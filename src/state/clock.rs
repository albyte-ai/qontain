//! UTC calendar dates and timestamps, without a date library.

const SECS_PER_DAY: u64 = 86_400;
const SECS_PER_HOUR: u64 = 3600;
const SECS_PER_MINUTE: u64 = 60;

/// Seconds since the Unix epoch.
pub fn now_secs() -> u64 {
    since_epoch().as_secs()
}

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> u64 {
    u64::try_from(since_epoch().as_millis()).unwrap_or(u64::MAX)
}

/// Zero for a clock set before 1970.
fn since_epoch() -> std::time::Duration {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
}

/// The UTC (year, month, day) of `secs` since the epoch.
pub fn utc_date(secs: u64) -> (i64, u32, u32) {
    // civil_from_days, from Howard Hinnant's date algorithms.
    let z = (secs / SECS_PER_DAY) as i64 + 719_468;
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
    let t = secs % SECS_PER_DAY;
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        t / SECS_PER_HOUR,
        t % SECS_PER_HOUR / SECS_PER_MINUTE,
        t % SECS_PER_MINUTE
    )
}

#[cfg(test)]
mod tests;
