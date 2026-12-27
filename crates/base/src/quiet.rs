use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::Level;

const PAUSE: Duration = Duration::from_secs(10);

/// For lines that strangers can cause: one now and then, however many of them come.
#[derive(Default)]
pub struct QuietLog(Mutex<(Option<Instant>, u64)>);

impl QuietLog {
  /// With the level `warn`.
  pub fn log(&self, line: &str) {
    self.tell(line, |line| Level::Warning.log(line));
  }

  /// With the level `error`.
  pub fn error(&self, line: &str) {
    self.tell(line, |line| Level::Error.log(line));
  }

  /// For trouble with the logs themselves.
  pub fn log_at_once(&self, line: &str) {
    self.tell(line, crate::log_at_once);
  }

  fn tell(&self, line: &str, how: impl Fn(&str)) {
    if let Some(left_out) = self.next(Instant::now()) {
      match left_out {
        0 => how(line),
        _ => how(&format!("{line} (and {left_out} more like it)")),
      }
    }
  }

  /// How many lines were left out before this one, if it may be written.
  fn next(&self, now: Instant) -> Option<u64> {
    let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
    let (last, left_out) = &mut *state;
    if last.is_some_and(|last| now.saturating_duration_since(last) < PAUSE) {
      *left_out += 1;
      return None;
    }
    *last = Some(now);
    Some(std::mem::take(left_out))
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn counts_what_it_leaves_out() {
    let quiet = QuietLog::default();
    let start = Instant::now();
    assert_eq!(quiet.next(start), Some(0));
    assert_eq!(quiet.next(start), None);
    assert_eq!(quiet.next(start), None);
    assert_eq!(quiet.next(start + PAUSE), Some(2));
    assert_eq!(quiet.next(start + PAUSE * 2), Some(0));
  }
}
