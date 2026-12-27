//! What keeps a pool from being asked for more than it can do.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use limentin_config::{Adaptive, Failing};

/// The first guess, before any answer.
const START: f64 = 20.0;
/// An answer that takes this much longer than usual is still fine.
const TOLERANCE: f64 = 1.5;
/// How much one answer changes the limit.
const STEP: f64 = 0.2;
/// How many answers "usual" looks back on.
const MEMORY: f64 = 600.0;
/// Requests that may wait on the server, so that the limit can grow at all.
const ROOM: f64 = 4.0;

/// Finds out how many requests at the same time a server does well with. As long as its answers
/// take as long as always, it gets more of them. Once they take longer, it gets fewer.
#[derive(Clone, Copy, Debug)]
pub struct Limit {
  most: f64,
  /// In seconds.
  usual: f64,
}

impl Limit {
  pub fn new() -> Self {
    Self {
      most: START,
      usual: 0.0,
    }
  }

  #[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the bounds of the config keep it small and above zero"
  )]
  pub fn now(&self, bounds: Adaptive) -> usize {
    (self.most as usize).clamp(bounds.min, bounds.max)
  }

  /// `active`: the requests on the server at that time. After
  /// <https://github.com/Netflix/concurrency-limits>, "gradient 2".
  #[expect(clippy::cast_precision_loss, reason = "these numbers are small")]
  pub fn answered(&mut self, time: Duration, active: usize, bounds: Adaptive) {
    let time = time.as_secs_f64().max(0.000_001);
    if self.usual == 0.0 {
      self.usual = time;
    }
    self.usual += (time - self.usual) / MEMORY;
    if self.usual > time * 2.0 {
      // The server got faster, and it would take long to notice.
      self.usual *= 0.95;
    }
    if (active as f64) < self.most / 2.0 {
      // Nobody asks for more, so nothing says that more would work.
      return;
    }
    let slower = (TOLERANCE * self.usual / time).clamp(0.5, 1.0);
    let wanted = self.most * slower + ROOM;
    self.set(self.most * (1.0 - STEP) + wanted * STEP, bounds);
  }

  pub fn failed(&mut self, bounds: Adaptive) {
    self.set(self.most * 0.9, bounds);
  }

  #[expect(clippy::cast_precision_loss, reason = "these numbers are small")]
  fn set(&mut self, most: f64, bounds: Adaptive) {
    self.most = most.clamp(bounds.min as f64, bounds.max as f64);
  }
}

/// Requests of a pool and those that failed, within the last seconds.
#[derive(Clone, Copy, Debug)]
pub struct Failures {
  start: Instant,
  now: (u32, u32),
  before: (u32, u32),
}

impl Failures {
  pub fn new(now: Instant) -> Self {
    Self {
      start: now,
      now: (0, 0),
      before: (0, 0),
    }
  }

  fn move_to(&mut self, now: Instant, window: Duration) {
    let age = now.saturating_duration_since(self.start);
    if age < window {
      return;
    }
    self.before = if age < window * 2 { self.now } else { (0, 0) };
    self.now = (0, 0);
    self.start = now;
  }

  pub fn add(&mut self, is_failure: bool, now: Instant, config: Failing) {
    self.move_to(now, config.window);
    self.now.0 = self.now.0.saturating_add(1);
    self.now.1 = self.now.1.saturating_add(u32::from(is_failure));
  }

  /// The part of new requests to refuse, from 0 to 0.9. Some always get through, or nobody would
  /// notice that the pool works again.
  pub fn refuse(&mut self, now: Instant, config: Failing) -> f64 {
    self.move_to(now, config.window);
    let all = self.now.0.saturating_add(self.before.0);
    let failed = self.now.1.saturating_add(self.before.1);
    if all < config.requests {
      return 0.0;
    }
    let part = f64::from(failed) / f64::from(all.max(1));
    let allowed = f64::from(config.percent) / 100.0;
    ((part - allowed) / (1.0 - allowed).max(0.01)).clamp(0.0, 0.9)
  }
}

/// Second tries cost work when there is least of it to spare, so there are only so many of them.
/// In hundredths of a try. Without trouble it is full, and then nobody changes it.
#[derive(Debug)]
pub struct Budget(AtomicU32);

const ONE_TRY: u32 = 100;
const MOST_SAVED: u32 = 100 * ONE_TRY;

impl Budget {
  pub fn new() -> Self {
    Self(AtomicU32::new(MOST_SAVED))
  }

  pub fn request(&self, percent: u32) {
    if self.0.load(Ordering::Relaxed) < MOST_SAVED {
      let add = |saved: u32| Some(saved.saturating_add(percent).min(MOST_SAVED));
      let _ = self.0.try_update(Ordering::Relaxed, Ordering::Relaxed, add);
    }
  }

  pub fn try_again(&self) -> bool {
    let take = |saved: u32| saved.checked_sub(ONE_TRY);
    let taken = self
      .0
      .try_update(Ordering::Relaxed, Ordering::Relaxed, take);
    taken.is_ok()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  const BOUNDS: Adaptive = Adaptive { min: 1, max: 1000 };

  /// A server that works on `parallel` requests at once, each for 10 ms, and lets the others wait.
  #[expect(clippy::cast_precision_loss, reason = "a small number")]
  fn after(limit: &mut Limit, parallel: usize, answers: usize) -> usize {
    for _ in 0..answers {
      let active = limit.now(BOUNDS);
      let waiting = (active as f64 / parallel as f64).max(1.0);
      limit.answered(Duration::from_secs_f64(0.01 * waiting), active, BOUNDS);
    }
    limit.now(BOUNDS)
  }

  #[test]
  fn finds_out_what_a_server_can_do() {
    let mut limit = Limit::new();
    let big = after(&mut limit, 100, 500);
    assert!((100..220).contains(&big), "{big}");
    let small = after(&mut limit, 10, 200);
    assert!((5..60).contains(&small), "it became weaker: {small}");
    limit.answered(Duration::from_millis(10), 0, BOUNDS);
    assert_eq!(limit.now(BOUNDS), small, "one request says nothing");
    assert_eq!(limit.now(Adaptive { min: 1, max: 3 }), 3);
  }

  #[test]
  fn refuses_more_the_more_fails() {
    let config = Failing {
      percent: 50,
      window: Duration::from_secs(10),
      requests: 20,
    };
    let start = Instant::now();
    let mut failures = Failures::new(start);
    (0..19).for_each(|_| failures.add(true, start, config));
    assert!(failures.refuse(start, config) <= 0.0, "too few to say");
    (0..19).for_each(|_| failures.add(false, start, config));
    assert!(failures.refuse(start, config) <= 0.0);
    (0..38).for_each(|_| failures.add(true, start, config));
    let part = failures.refuse(start, config);
    assert!((0.45..0.55).contains(&part), "{part}");
    let later = start + config.window * 3;
    assert!(failures.refuse(later, config) <= 0.0);
  }

  #[test]
  fn second_tries_run_out() {
    let budget = Budget::new();
    let tries = |budget: &Budget| (0..1000).filter(|_| budget.try_again()).count();
    assert_eq!(tries(&budget), 100);
    (0..100).for_each(|_| budget.request(20));
    assert!((19..=20).contains(&tries(&budget)));
  }
}
