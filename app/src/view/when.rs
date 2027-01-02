//! Days, times and sizes as the user reads them. The interface is English, so they are too, whatever the
//! system's language; what day it is, its time zone says (`crate::bridge::field`).

const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// A minute in the user's time zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Moment {
    year: u64,
    /// From 0 on.
    month: usize,
    day: u64,
    hour: u64,
    minute: u64,
}

impl Moment {
    /// From one number, `yyyymmddhhmm`; `None` when that is no moment.
    #[must_use]
    pub fn of_number(number: i64) -> Option<Self> {
        let number = u64::try_from(number).ok()?;
        let month = usize::try_from(number / 1_000_000 % 100).ok()?;
        let moment = Self {
            year: number / 100_000_000,
            month: month.checked_sub(1)?,
            day: number / 10_000 % 100,
            hour: number / 100 % 100,
            minute: number % 100,
        };
        let is = moment.month < MONTHS.len()
            && (1..=31).contains(&moment.day)
            && moment.hour < 24
            && moment.minute < 60;
        is.then_some(moment)
    }

    fn month(&self) -> &'static str {
        MONTHS.get(self.month).copied().unwrap_or_default()
    }

    fn time(&self) -> String {
        format!("{:02}:{:02}", self.hour, self.minute)
    }

    /// "18 December 2026, 16:20".
    #[must_use]
    pub fn full(&self) -> String {
        format!(
            "{} {} {}, {}",
            self.day,
            self.month(),
            self.year,
            self.time()
        )
    }

    /// "today" or "on 3 January", with the year when it is not that of `now`.
    #[must_use]
    pub fn day(&self, now: &Self) -> String {
        if (self.year, self.month, self.day) == (now.year, now.month, now.day) {
            "today".to_owned()
        } else if self.year == now.year {
            format!("on {} {}", self.day, self.month())
        } else {
            format!("on {} {} {}", self.day, self.month(), self.year)
        }
    }

    /// "today at 10:41".
    #[must_use]
    pub fn day_and_time(&self, now: &Self) -> String {
        format!("{} at {}", self.day(now), self.time())
    }
}

/// How large a file is: "138 KB".
#[must_use]
pub fn size(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * KB;
    if bytes < MB {
        format!("{} KB", bytes.div_ceil(KB))
    } else {
        // Tenths, without a detour through numbers that are not exact.
        let tenths = bytes.saturating_mul(10) / MB;
        format!("{}.{} MB", tenths / 10, tenths % 10)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn moment(number: i64) -> Moment {
        Moment::of_number(number).unwrap()
    }

    #[test]
    fn a_moment_is_told_in_words() {
        let now = moment(202612181620);
        assert_eq!(now.full(), "18 December 2026, 16:20");
        assert_eq!(now.day(&now), "today");
        assert_eq!(moment(202612180905).day_and_time(&now), "today at 09:05");
        assert_eq!(moment(202601030000).day(&now), "on 3 January");
        assert_eq!(moment(202512181620).day(&now), "on 18 December 2025");
    }

    #[test]
    fn what_is_no_moment_is_none() {
        for number in [
            0,
            -1,
            202600181620,
            202613181620,
            202612001620,
            202612321620,
            202612182400,
            202612181660,
        ] {
            assert_eq!(Moment::of_number(number), None, "{number}");
        }
    }

    #[test]
    fn a_size_is_told_as_people_read_it() {
        assert_eq!(size(0), "0 KB");
        assert_eq!(size(1), "1 KB");
        assert_eq!(size(138 * 1024), "138 KB");
        assert_eq!(size(1024 * 1024 * 3 / 2), "1.5 MB");
        assert_eq!(size(u64::MAX).split(' ').next_back(), Some("MB"));
    }
}
