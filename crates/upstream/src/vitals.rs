//! What we know about the health of one server. Decisions only: the time comes from the caller.

use std::time::{Duration, Instant};

use limentin_config::{Health, Passive};

#[derive(Debug)]
pub struct Vitals {
  checked: Checked,
  /// Checks in a row that say the opposite of `checked`.
  against: u32,
  /// Requests in a row that failed.
  failed: u32,
  paused_until: Option<Instant>,
  up_since: Instant,
  /// What went wrong with the last request that didn't work.
  trouble: Option<(String, Instant)>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Checked {
  /// Not yet, or never because the pool has no checks.
  Unknown,
  Up,
  Down(String),
}

/// How willingly a server is used, best first.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Readiness {
  Ready,
  /// Its first check isn't done.
  Unproven,
  /// Requests to it failed a moment ago. Still better than no server at all.
  Paused,
  Down,
}

/// Whether a request has to look closer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mood {
  Troubled,
  /// Nothing went wrong, but no check has said that it works.
  Unproven,
  Good,
}

/// Something worth a line in the log.
#[derive(Debug, Eq, PartialEq)]
pub enum Change {
  Up,
  Down(String),
  Paused,
}

impl Vitals {
  pub fn new(now: Instant) -> Self {
    Self {
      checked: Checked::Unknown,
      against: 0,
      failed: 0,
      paused_until: None,
      up_since: now,
      trouble: None,
    }
  }

  /// The pool has no checks, or other ones than before.
  pub fn forget_checks(&mut self) {
    self.checked = Checked::Unknown;
    self.against = 0;
  }

  pub fn mood(&self) -> Mood {
    let is_calm = self.failed == 0 && self.paused_until.is_none();
    match &self.checked {
      Checked::Unknown if is_calm => Mood::Unproven,
      Checked::Up if is_calm => Mood::Good,
      _ => Mood::Troubled,
    }
  }

  pub fn readiness(&self, has_checks: bool, now: Instant) -> Readiness {
    match &self.checked {
      Checked::Down(_) => Readiness::Down,
      _ if self.paused_until.is_some_and(|until| now < until) => Readiness::Paused,
      Checked::Unknown if has_checks => Readiness::Unproven,
      _ => Readiness::Ready,
    }
  }

  pub fn why_down(&self) -> Option<&str> {
    match &self.checked {
      Checked::Down(reason) => Some(reason),
      _ => None,
    }
  }

  pub fn check_done(
    &mut self,
    result: Result<(), String>,
    health: &Health,
    now: Instant,
  ) -> Option<Change> {
    let next = match (&self.checked, result) {
      (Checked::Up, Ok(())) => {
        self.against = 0;
        return None;
      }
      (Checked::Down(_), Err(reason)) => {
        self.against = 0;
        self.checked = Checked::Down(reason);
        return None;
      }
      // The first check decides alone.
      (Checked::Unknown, Ok(())) => Checked::Up,
      (Checked::Unknown, Err(reason)) => Checked::Down(reason),
      (Checked::Up, Err(reason)) => {
        self.against += 1;
        if self.against < health.fall {
          return None;
        }
        Checked::Down(reason)
      }
      (Checked::Down(_), Ok(())) => {
        self.against += 1;
        if self.against < health.rise {
          return None;
        }
        Checked::Up
      }
    };
    self.against = 0;
    let change = match &next {
      Checked::Down(reason) => Change::Down(reason.clone()),
      _ => {
        // A server that only got its first check was never away.
        if matches!(self.checked, Checked::Down(_)) {
          self.up_since = now;
        }
        self.failed = 0;
        self.paused_until = None;
        Change::Up
      }
    };
    self.checked = next;
    Some(change)
  }

  /// The words for people, and how long ago it was.
  pub fn last_trouble(&self) -> Option<(String, Duration)> {
    let (what, when) = self.trouble.as_ref()?;
    Some((what.clone(), when.elapsed()))
  }

  pub fn went_wrong(&mut self, what: &str, now: Instant) {
    self.trouble = Some((what.to_owned(), now));
  }

  pub fn request_worked(&mut self) {
    self.failed = 0;
    self.paused_until = None;
  }

  pub fn request_failed(&mut self, passive: Passive, now: Instant) -> Option<Change> {
    self.failed = self.failed.saturating_add(1);
    if passive.failures == 0 || self.failed < passive.failures {
      return None;
    }
    let was_paused = self.paused_until.is_some_and(|until| now < until);
    // After the pause, one more failure is enough for the next one.
    self.paused_until = now.checked_add(passive.pause);
    self.up_since = self.paused_until.unwrap_or(now);
    (!was_paused).then_some(Change::Paused)
  }

  /// How much of its weight a server gets, in thousandths, while it warms up.
  pub fn share(&self, slow_start: Duration, now: Instant) -> u64 {
    let up = now.saturating_duration_since(self.up_since);
    if up >= slow_start {
      return 1000;
    }
    let share = up
      .as_millis()
      .saturating_mul(1000)
      .checked_div(slow_start.as_millis())
      .unwrap_or(1000);
    u64::try_from(share).unwrap_or(1000).clamp(10, 1000)
  }
}

#[cfg(test)]
mod tests {
  use limentin_config::Check;

  use super::*;

  const SECOND: Duration = Duration::from_secs(1);

  fn health() -> Health {
    Health {
      check: Check::Connect,
      interval: SECOND,
      timeout: SECOND,
      rise: 2,
      fall: 3,
    }
  }

  fn bad() -> Result<(), String> {
    Err("refused".to_owned())
  }

  #[test]
  fn the_first_check_decides_alone() {
    let now = Instant::now();
    let mut vitals = Vitals::new(now);
    assert_eq!(vitals.readiness(true, now), Readiness::Unproven);
    assert_eq!(vitals.readiness(false, now), Readiness::Ready);
    assert_eq!(
      vitals.check_done(bad(), &health(), now),
      Some(Change::Down("refused".to_owned()))
    );
    assert_eq!(vitals.readiness(true, now), Readiness::Down);
    assert_eq!(vitals.why_down(), Some("refused"));
  }

  #[test]
  fn falls_after_three_bad_checks_in_a_row_and_rises_after_two_good_ones() {
    let now = Instant::now();
    let mut vitals = Vitals::new(now);
    let mut check = |result| vitals.check_done(result, &health(), now);
    assert_eq!(check(Ok(())), Some(Change::Up));
    assert_eq!(check(bad()), None);
    assert_eq!(check(bad()), None);
    // A good one in between starts the count again.
    assert_eq!(check(Ok(())), None);
    assert_eq!(check(bad()), None);
    assert_eq!(check(bad()), None);
    assert!(matches!(check(bad()), Some(Change::Down(_))));
    assert_eq!(check(Ok(())), None);
    assert_eq!(check(bad()), None);
    assert_eq!(check(Ok(())), None);
    assert_eq!(check(Ok(())), Some(Change::Up));
  }

  #[test]
  fn failed_requests_pause_a_server_and_then_one_is_enough() {
    let start = Instant::now();
    let passive = Passive {
      failures: 2,
      pause: SECOND * 10,
    };
    let mut vitals = Vitals::new(start);
    assert_eq!(vitals.request_failed(passive, start), None);
    vitals.request_worked();
    assert_eq!(vitals.request_failed(passive, start), None);
    assert_eq!(vitals.request_failed(passive, start), Some(Change::Paused));
    assert_eq!(vitals.readiness(false, start), Readiness::Paused);
    let later = start + SECOND * 10;
    assert_eq!(vitals.readiness(false, later), Readiness::Ready);
    assert_eq!(vitals.request_failed(passive, later), Some(Change::Paused));
    vitals.request_worked();
    assert_eq!(vitals.readiness(false, later), Readiness::Ready);
  }

  #[test]
  fn never_pauses_when_told_so() {
    let now = Instant::now();
    let mut vitals = Vitals::new(now);
    let passive = Passive {
      failures: 0,
      pause: SECOND,
    };
    for _ in 0..100 {
      assert_eq!(vitals.request_failed(passive, now), None);
    }
  }

  #[test]
  fn a_server_that_comes_back_warms_up() {
    let start = Instant::now();
    let mut vitals = Vitals::new(start);
    let health = Health {
      rise: 1,
      ..health()
    };
    vitals.check_done(bad(), &health, start);
    vitals.check_done(Ok(()), &health, start);
    let slow = SECOND * 10;
    assert_eq!(vitals.share(slow, start), 10);
    assert_eq!(vitals.share(slow, start + SECOND * 5), 500);
    assert_eq!(vitals.share(slow, start + SECOND * 10), 1000);
    assert_eq!(vitals.share(Duration::ZERO, start), 1000);
  }

  #[test]
  fn a_request_looks_closer_only_at_a_server_with_trouble() {
    let now = Instant::now();
    let mut vitals = Vitals::new(now);
    assert_eq!(vitals.mood(), Mood::Unproven);
    vitals.check_done(Ok(()), &health(), now);
    assert_eq!(vitals.mood(), Mood::Good);
    let passive = Passive {
      failures: 3,
      pause: SECOND,
    };
    vitals.request_failed(passive, now);
    assert_eq!(vitals.mood(), Mood::Troubled);
    vitals.request_worked();
    assert_eq!(vitals.mood(), Mood::Good);
    for _ in 0..3 {
      vitals.check_done(bad(), &health(), now);
    }
    assert_eq!(vitals.mood(), Mood::Troubled);
  }
}
