//! How the daemon writes an alert's record, for whoever reads it: its time, and
//! how far a group's numbers go without a gap.

/// The daemon stores every alert of a group up to this number, and only some
/// after it (spec 2026-12-23 alert grouping §4): from here on the highest
/// number stored is the least there were.
pub const ALL_STORED: u64 = 100;

/// RFC 3339 UTC with millisecond precision, from a wall-clock millisecond
/// count. Written by hand because the dependency set has no date crate.
pub fn format_ts(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let millis = ms % 1000;
    // Days since the Unix epoch, converted with the civil-from-days
    // algorithm (Howard Hinnant's, public domain).
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60,
        millis
    )
}

/// What [`format_ts`] wrote, in ms again; `None` for any other text.
pub fn parse_ts(ts: &str) -> Option<u64> {
    let shape = ts.len() == 24
        && ts.bytes().enumerate().all(|(i, c)| match i {
            4 | 7 => c == b'-',
            10 => c == b'T',
            13 | 16 => c == b':',
            19 => c == b'.',
            23 => c == b'Z',
            _ => c.is_ascii_digit(),
        });
    if !shape {
        return None;
    }
    let n = |from: usize, to: usize| ts[from..to].parse::<i64>().ok();
    let (y, mo, d) = (n(0, 4)?, n(5, 7)?, n(8, 10)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    // Days from the civil date, as `format_ts` turns them back.
    let y = if mo <= 2 { y - 1 } else { y };
    let (era, yoe) = (y.div_euclid(400), y.rem_euclid(400));
    let doy = (153 * ((mo + 9) % 12) + 2) / 5 + d - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    let s = days * 86_400 + n(11, 13)? * 3_600 + n(14, 16)? * 60 + n(17, 19)?;
    u64::try_from(s * 1_000 + n(20, 23)?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_is_written_as_rfc3339_in_utc() {
        for (ms, want) in [
            (0, "1970-01-01T00:00:00.000Z"),
            // Checked against `date -u -d @1763000571`.
            (1_763_000_571_123, "2025-11-13T02:22:51.123Z"),
            // `date -u -d @1709164800`: a leap day.
            (1_709_164_800_000, "2024-02-29T00:00:00.000Z"),
        ] {
            assert_eq!(format_ts(ms), want);
        }
    }

    #[test]
    fn a_time_is_read_as_it_was_written() {
        for ms in [0, 951_782_400_123, 1_798_034_531_123, 4_102_444_799_999] {
            assert_eq!(parse_ts(&format_ts(ms)), Some(ms));
        }
        for bad in [
            "",
            "2026-12-23",
            "2026-13-01T00:00:00.000Z",
            "2026-12-23T14:02:11.12éZ",
        ] {
            assert_eq!(parse_ts(bad), None, "{bad}");
        }
    }
}
