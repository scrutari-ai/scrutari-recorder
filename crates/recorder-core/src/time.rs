const MILLIS_PER_SECOND: u64 = 1_000;
const SECONDS_PER_MINUTE: u64 = 60;
const SECONDS_PER_HOUR: u64 = 3_600;
const SECONDS_PER_DAY: u64 = 86_400;
const DAYS_FROM_YEAR_ZERO_TO_EPOCH: u64 = 719_468;
const DAYS_PER_ERA: u64 = 146_097;
const YEARS_PER_ERA: u64 = 400;
const RFC3339_LEN: usize = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Timestamp {
    unix_millis: u64,
}

impl Timestamp {
    pub const fn from_unix_millis(unix_millis: u64) -> Self {
        Self { unix_millis }
    }

    pub const fn unix_millis(self) -> u64 {
        self.unix_millis
    }

    pub fn to_rfc3339(self) -> String {
        let millis = self.unix_millis % MILLIS_PER_SECOND;
        let total_seconds = self.unix_millis / MILLIS_PER_SECOND;
        let second_of_day = total_seconds % SECONDS_PER_DAY;
        let (year, month, day) = civil_from_days(total_seconds / SECONDS_PER_DAY);
        let hour = second_of_day / SECONDS_PER_HOUR;
        let minute = (second_of_day % SECONDS_PER_HOUR) / SECONDS_PER_MINUTE;
        let second = second_of_day % SECONDS_PER_MINUTE;
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
    }

    pub fn parse_rfc3339(text: &str) -> Option<Self> {
        const SEPARATORS: [(usize, u8); 7] = [
            (4, b'-'),
            (7, b'-'),
            (10, b'T'),
            (13, b':'),
            (16, b':'),
            (19, b'.'),
            (23, b'Z'),
        ];
        let bytes = text.as_bytes();
        let well_formed = bytes.len() == RFC3339_LEN
            && SEPARATORS
                .iter()
                .all(|(index, expected)| bytes.get(*index) == Some(expected));
        if !well_formed {
            return None;
        }
        let number = |from: usize, to: usize| -> Option<u64> {
            let digits = text.get(from..to)?;
            digits
                .bytes()
                .all(|byte| byte.is_ascii_digit())
                .then(|| digits.parse().ok())?
        };
        let days = days_from_civil(number(0, 4)?, number(5, 7)?, number(8, 10)?)?;
        let seconds = days
            .checked_mul(SECONDS_PER_DAY)?
            .checked_add(number(11, 13)?.checked_mul(SECONDS_PER_HOUR)?)?
            .checked_add(number(14, 16)?.checked_mul(SECONDS_PER_MINUTE)?)?
            .checked_add(number(17, 19)?)?;
        let unix_millis = seconds
            .checked_mul(MILLIS_PER_SECOND)?
            .checked_add(number(20, 23)?)?;
        let parsed = Self { unix_millis };
        (parsed.to_rfc3339() == text).then_some(parsed)
    }
}

fn days_from_civil(year: u64, month: u64, day: u64) -> Option<u64> {
    if !(1..=12).contains(&month) || day == 0 {
        return None;
    }
    let march_based_year = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let shifted_month = if month > 2 {
        month.checked_sub(3)?
    } else {
        month.checked_add(9)?
    };
    let era = march_based_year / YEARS_PER_ERA;
    let year_of_era = march_based_year % YEARS_PER_ERA;
    let day_of_year = shifted_month
        .checked_mul(153)?
        .checked_add(2)?
        .checked_div(5)?
        .checked_add(day)?
        .checked_sub(1)?;
    let day_of_era = year_of_era
        .checked_mul(365)?
        .checked_add(year_of_era / 4)?
        .checked_sub(year_of_era / 100)?
        .checked_add(day_of_year)?;
    era.checked_mul(DAYS_PER_ERA)?
        .checked_add(day_of_era)?
        .checked_sub(DAYS_FROM_YEAR_ZERO_TO_EPOCH)
}

fn civil_from_days(days_since_epoch: u64) -> (u64, u64, u64) {
    let shifted = days_since_epoch.saturating_add(DAYS_FROM_YEAR_ZERO_TO_EPOCH);
    let era = shifted / DAYS_PER_ERA;
    let day_of_era = shifted % DAYS_PER_ERA;
    let year_of_era = day_of_era
        .saturating_sub(day_of_era / 1_460)
        .saturating_add(day_of_era / 36_524)
        .saturating_sub(day_of_era / 146_096)
        / 365;
    let days_before_year = year_of_era
        .saturating_mul(365)
        .saturating_add(year_of_era / 4)
        .saturating_sub(year_of_era / 100);
    let day_of_year = day_of_era.saturating_sub(days_before_year);
    let shifted_month = day_of_year.saturating_mul(5).saturating_add(2) / 153;
    let days_before_month = shifted_month.saturating_mul(153).saturating_add(2) / 5;
    let day = day_of_year
        .saturating_sub(days_before_month)
        .saturating_add(1);
    let month = if shifted_month < 10 {
        shifted_month.saturating_add(3)
    } else {
        shifted_month.saturating_sub(9)
    };
    let march_based_year = era
        .saturating_mul(YEARS_PER_ERA)
        .saturating_add(year_of_era);
    let year = if month <= 2 {
        march_based_year.saturating_add(1)
    } else {
        march_based_year
    };
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::Timestamp;

    #[test]
    fn formats_known_instants() {
        let cases = [
            (0, "1970-01-01T00:00:00.000Z"),
            (951_782_400_000, "2000-02-29T00:00:00.000Z"),
            (951_868_799_999, "2000-02-29T23:59:59.999Z"),
            (1_709_251_199_000, "2024-02-29T23:59:59.000Z"),
            (1_797_688_805_123, "2026-12-19T14:00:05.123Z"),
            (4_102_444_800_000, "2100-01-01T00:00:00.000Z"),
        ];
        for (unix_millis, expected) in cases {
            assert_eq!(
                Timestamp::from_unix_millis(unix_millis).to_rfc3339(),
                expected
            );
        }
    }

    #[test]
    fn parsing_reverses_formatting_and_refuses_anything_else() {
        for millis in [
            0,
            951_782_400_000,
            951_868_799_999,
            1_709_251_199_000,
            1_797_688_805_123,
        ] {
            let timestamp = Timestamp::from_unix_millis(millis);
            assert_eq!(
                Timestamp::parse_rfc3339(&timestamp.to_rfc3339()),
                Some(timestamp)
            );
        }
        for refused in [
            "",
            "2026-12-19T15:00:00Z",
            "2026-12-19 15:00:00.000Z",
            "2026-02-30T15:00:00.000Z",
            "2026-13-01T15:00:00.000Z",
            "2026-12-19T24:00:00.000Z",
            "1969-12-31T23:59:59.999Z",
            "2026-12-19T15:00:00.000+",
            "2026-12-1xT15:00:00.000Z",
        ] {
            assert_eq!(
                Timestamp::parse_rfc3339(refused),
                None,
                "accepted {refused}"
            );
        }
    }
}
