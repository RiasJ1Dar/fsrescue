//! Windows FILETIME helpers, without a date crate.
//!
//! Every file system here reports times as FILETIME (100-nanosecond intervals
//! since 1601-01-01). NTFS stores it natively; FAT and exFAT store calendar
//! fields that are converted on the way in.

/// FILETIME of 1970-01-01 00:00:00 UTC.
const EPOCH_DIFF: u64 = 116_444_736_000_000_000;

/// Convert a Windows FILETIME to Unix seconds, or `None` if the time is unset
/// or predates 1970.
pub fn filetime_to_unix(ft: u64) -> Option<i64> {
    if ft < EPOCH_DIFF {
        return None;
    }
    Some(((ft - EPOCH_DIFF) / 10_000_000) as i64)
}

/// Format a FILETIME as `YYYY-MM-DD HH:MM:SS` (no time zone conversion), or
/// `-` when it is unset.
pub fn format_filetime(ft: u64) -> String {
    let Some(secs) = filetime_to_unix(ft) else {
        return "-".to_string();
    };
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

/// Howard Hinnant's algorithm: days since the Unix epoch → calendar date.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Inverse of [`civil_from_days`]: calendar date → days since the Unix epoch.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// Calendar date and time → FILETIME, or `None` for an impossible date.
///
/// FAT and exFAT store time as separate fields; both convert here so the rest
/// of the crate only deals with FILETIME.
pub(crate) fn civil_to_filetime(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    hundredths: u32,
) -> Option<u64> {
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
        || !(1601..=30_000).contains(&year)
    {
        return None;
    }
    let secs =
        days_from_civil(year, month, day) * 86_400 + (hour * 3600 + minute * 60 + second) as i64;
    let ft = secs
        .checked_mul(10_000_000)?
        .checked_add(hundredths as i64 * 100_000)?
        .checked_add(EPOCH_DIFF as i64)?;
    u64::try_from(ft).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_converts_to_a_readable_date() {
        // 2021-01-01 00:00:00 UTC = unix 1_609_459_200
        let ft = 132_539_328_000_000_000u64;
        assert_eq!(format_filetime(ft), "2021-01-01 00:00:00");
        assert_eq!(format_filetime(0), "-");
    }

    #[test]
    fn civil_time_round_trips_through_filetime() {
        let ft = civil_to_filetime(2026, 11, 6, 17, 45, 30, 0).unwrap();
        assert_eq!(format_filetime(ft), "2026-11-06 17:45:30");
        assert_eq!(
            civil_to_filetime(2021, 1, 1, 0, 0, 0, 0),
            Some(132_539_328_000_000_000)
        );
        assert!(civil_to_filetime(2021, 13, 1, 0, 0, 0, 0).is_none());
    }
}
