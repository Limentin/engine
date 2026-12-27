use std::time::{SystemTime, UNIX_EPOCH};

const DAY: u64 = 24 * 60 * 60;
const WEEKDAYS: [&str; 7] = ["thu", "fri", "sat", "sun", "mon", "tue", "wed"];

/// A moment as a date and a time of day in UTC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Utc {
  /// Since the first day of 1970.
  days: u64,
  seconds: u64,
  milliseconds: u32,
}

impl Utc {
  #[must_use]
  pub fn now() -> Self {
    Self::from(SystemTime::now())
  }

  #[must_use]
  pub fn hour(self) -> u64 {
    self.seconds / 3600
  }

  #[must_use]
  pub fn minute(self) -> u64 {
    self.seconds / 60 % 60
  }

  /// `mon` to `sun`.
  #[must_use]
  pub fn weekday(self) -> &'static str {
    let place = usize::try_from(self.days % 7).unwrap_or(0);
    WEEKDAYS.get(place).copied().unwrap_or_default()
  }

  /// `2026-12-26`
  #[must_use]
  pub fn date(self) -> String {
    // <https://howardhinnant.github.io/date_algorithms.html#civil_from_days>, for days from 1970.
    // Years start in March there, so that the leap day is the last one.
    let days = self.days + 719_468;
    let era = days / 146_097;
    let day = days % 146_097;
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = year + era * 400 + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
  }

  /// The seconds since 1970, such as `1766741400.123`.
  #[must_use]
  pub fn unix(self) -> String {
    format!(
      "{}.{:03}",
      self.days * DAY + self.seconds,
      self.milliseconds
    )
  }

  /// `2026-12-26T09:30:00.123Z`
  #[must_use]
  pub fn stamp(self) -> String {
    format!(
      "{}T{:02}:{:02}:{:02}.{:03}Z",
      self.date(),
      self.hour(),
      self.minute(),
      self.seconds % 60,
      self.milliseconds
    )
  }
}

impl From<SystemTime> for Utc {
  fn from(time: SystemTime) -> Self {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    Self {
      days: since.as_secs() / DAY,
      seconds: since.as_secs() % DAY,
      milliseconds: since.subsec_millis(),
    }
  }
}

#[cfg(test)]
mod tests {
  use std::time::Duration;

  use super::*;

  #[test]
  fn knows_the_calendar() {
    for (seconds, stamp, weekday) in [
      (0, "1970-01-01T00:00:00.500Z", "thu"),
      (951_782_400, "2000-02-29T00:00:00.500Z", "tue"),
      (1_709_251_199, "2024-02-29T23:59:59.500Z", "thu"),
      (1_798_277_400, "2026-12-26T09:30:00.500Z", "sat"),
      (4_107_542_400, "2100-03-01T00:00:00.500Z", "mon"),
    ] {
      let time = Utc::from(UNIX_EPOCH + Duration::from_secs(seconds) + Duration::from_millis(500));
      assert_eq!((time.stamp().as_str(), time.weekday()), (stamp, weekday));
      assert_eq!(time.unix(), format!("{seconds}.500"));
    }
  }
}
