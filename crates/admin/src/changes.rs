//! Who changed what, and when.

use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};

use limentin_config::Role;
use serde::Serialize;

/// What the API still knows. The file has all.
const REMEMBERED: usize = 200;
/// Of a body, in characters.
const SHOWN: usize = 1000;

/// Whoever uses the API.
#[derive(Clone, Debug)]
pub struct Who {
  /// Nobody, if it came over the socket. That can only be the user who runs the gateway.
  pub name: Option<String>,
  pub role: Role,
  pub client: Option<IpAddr>,
}

impl Who {
  pub fn at_the_socket() -> Self {
    Self {
      name: None,
      role: Role::Admin,
      client: None,
    }
  }

  /// For the history.
  pub fn title(&self) -> &str {
    self.name.as_deref().unwrap_or("the API")
  }
}

#[derive(Clone, Debug, Serialize)]
pub struct Change {
  /// In UTC.
  pub at: String,
  pub gateway: String,
  pub who: String,
  pub role: &'static str,
  /// The address of whoever did it, or `socket`.
  pub from: String,
  /// Such as `PATCH /pools/web/servers/10.0.0.1:80`.
  pub did: String,
  #[serde(skip_serializing_if = "String::is_empty")]
  pub with: String,
  /// Why it didn't happen.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub refused: Option<String>,
  /// The number of the config that is in use after it.
  pub config: u64,
}

/// The start of a body. A whole config is in the history.
pub fn shorten(body: &str) -> String {
  body.trim().chars().take(SHOWN).collect()
}

#[derive(Default)]
pub struct Changes(Mutex<VecDeque<Change>>);

impl Changes {
  pub fn remember(&self, change: Change) {
    let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
    all.push_front(change);
    all.truncate(REMEMBERED);
  }

  /// Newest first.
  pub fn all(&self) -> Vec<Change> {
    let all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
    all.iter().cloned().collect()
  }
}

/// One line of JSON, which is on the disk before anybody hears that the change was made.
pub fn append(file: &PathBuf, change: &Change) -> io::Result<()> {
  let mut line = serde_json::to_vec(change)?;
  line.push(b'\n');
  let mut file = OpenOptions::new().create(true).append(true).open(file)?;
  file.write_all(&line)?;
  file.sync_data()
}

/// Such as `2026-12-24T18:00:00Z`, from milliseconds since 1970.
pub fn as_date(at: u64) -> String {
  let seconds = at / 1000;
  let (days, rest) = (seconds / 86_400, seconds % 86_400);
  // Years that begin in March, so that the odd day is the last one of a year.
  let days = days + 719_468;
  let era = days / 146_097;
  let day = days % 146_097;
  let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
  let day = day - (365 * year + year / 4 - year / 100);
  let month = (5 * day + 2) / 153;
  let day = day - (153 * month + 2) / 5 + 1;
  let month = if month < 10 { month + 3 } else { month - 9 };
  let year = year + era * 400 + u64::from(month <= 2);
  let (hour, minute, second) = (rest / 3600, rest / 60 % 60, rest % 60);
  format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn dates_are_right_around_odd_days() {
    for (seconds, date) in [
      (0, "1970-01-01T00:00:00Z"),
      (951_782_399, "2000-02-28T23:59:59Z"),
      (951_782_400, "2000-02-29T00:00:00Z"),
      (1_709_251_199, "2024-02-29T23:59:59Z"),
      (1_798_243_200, "2026-12-26T00:00:00Z"),
      (4_107_542_400, "2100-03-01T00:00:00Z"),
    ] {
      assert_eq!(as_date(seconds * 1000), date);
    }
  }
}
