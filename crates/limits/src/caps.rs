//! How much one virtual server lets in.

use std::sync::atomic::{AtomicIsize, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use limentin_workers::Each;

/// The counters of one virtual server or stream. They stay when the config changes.
#[derive(Default)]
pub struct Counters {
  /// Where only so many requests are allowed, all threads have to look at the same number.
  limited: AtomicUsize,
  counts: Each<Counts>,
  refused: AtomicU64,
  bucket: Mutex<Option<Bucket>>,
}

#[derive(Default)]
struct Counts {
  /// More may end on a thread than began there, so only the sum says something.
  active: AtomicIsize,
  requests: AtomicU64,
}

/// Requests that may still come right now, filled up all the time.
#[derive(Clone, Copy)]
struct Bucket {
  left: f64,
  at: Instant,
}

/// A request inside its virtual server. Dropping it makes room for another one.
pub struct Inside {
  counters: Arc<Counters>,
  is_limited: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Full {
  TooMany,
  TooFast,
}

impl Counters {
  /// Lets in at most `most` at the same time, and `rate` in each second.
  ///
  /// # Errors
  /// When there is no room.
  pub fn enter(
    self: &Arc<Self>,
    most: Option<usize>,
    rate: Option<u32>,
    now: Instant,
  ) -> Result<Inside, Full> {
    let counts = self.counts.mine();
    counts.requests.fetch_add(1, Ordering::Relaxed);
    let entered = most.is_none_or(|most| self.enter_limited(most));
    let result = if entered {
      let inside = Inside {
        counters: Arc::clone(self),
        is_limited: most.is_some(),
      };
      if most.is_none() {
        counts.active.fetch_add(1, Ordering::Relaxed);
      }
      match rate {
        Some(rate) if !self.is_in_time(rate, now) => Err(Full::TooFast),
        _ => Ok(inside),
      }
    } else {
      Err(Full::TooMany)
    };
    if result.is_err() {
      self.refused.fetch_add(1, Ordering::Relaxed);
    }
    result
  }

  fn enter_limited(&self, most: usize) -> bool {
    // Those from before the config had a limit.
    let free = most.saturating_sub(self.unlimited());
    let enter = |active: usize| (active < free).then_some(active + 1);
    let limited = &self.limited;
    let entered = limited.try_update(Ordering::AcqRel, Ordering::Acquire, enter);
    entered.is_ok()
  }

  fn unlimited(&self) -> usize {
    let all = self.counts.all();
    let sum = all.map(|one| one.active.load(Ordering::Relaxed)).sum();
    usize::try_from(isize::max(sum, 0)).unwrap_or(0)
  }

  /// A second's worth may come at once.
  fn is_in_time(&self, rate: u32, now: Instant) -> bool {
    let rate = f64::from(rate);
    let mut bucket = self.bucket.lock().unwrap_or_else(PoisonError::into_inner);
    let left = match *bucket {
      Some(Bucket { left, at }) => {
        (left + now.saturating_duration_since(at).as_secs_f64() * rate).min(rate)
      }
      None => rate,
    };
    let allowed = left >= 1.0;
    *bucket = Some(Bucket {
      left: if allowed { left - 1.0 } else { left },
      at: now,
    });
    allowed
  }

  /// Requests in progress, all so far, and those refused.
  #[must_use]
  pub fn numbers(&self) -> (usize, u64, u64) {
    let requests = self.counts.all();
    let requests = requests.map(|one| one.requests.load(Ordering::Relaxed));
    (
      self.limited.load(Ordering::Relaxed) + self.unlimited(),
      requests.sum(),
      self.refused.load(Ordering::Relaxed),
    )
  }
}

impl Drop for Inside {
  fn drop(&mut self) {
    let counters = &self.counters;
    if self.is_limited {
      counters.limited.fetch_sub(1, Ordering::AcqRel);
    } else {
      let counts = counters.counts.mine();
      counts.active.fetch_sub(1, Ordering::Relaxed);
    }
  }
}

#[cfg(test)]
mod tests {
  use std::time::Duration;

  use super::*;

  #[test]
  fn lets_in_as_many_as_allowed_at_the_same_time() {
    let counters = Arc::new(Counters::default());
    let now = Instant::now();
    let first = counters.enter(Some(2), None, now);
    let second = counters.enter(Some(2), None, now);
    assert!(first.is_ok() && second.is_ok());
    assert_eq!(
      counters.enter(Some(2), None, now).err(),
      Some(Full::TooMany)
    );
    drop(first);
    assert!(counters.enter(Some(2), None, now).is_ok());
    drop(second);
    assert_eq!(counters.numbers(), (0, 4, 1));
  }

  #[test]
  fn lets_in_as_many_per_second_as_allowed() {
    let counters = Arc::new(Counters::default());
    let start = Instant::now();
    let come = |count: u32, now: Instant| {
      (0..count)
        .filter(|_| counters.enter(None, Some(10), now).is_ok())
        .count()
    };
    assert_eq!(come(50, start), 10);
    assert_eq!(come(50, start + Duration::from_millis(500)), 5);
    // A long silence doesn't add up to more than a second's worth.
    assert_eq!(come(50, start + Duration::from_secs(60)), 10);
  }

  #[test]
  fn a_new_limit_counts_the_requests_from_before_it() {
    let counters = Arc::new(Counters::default());
    let now = Instant::now();
    let before = counters.enter(None, None, now).expect("room");
    let inside = counters.enter(Some(2), None, now).expect("room");
    assert_eq!(counters.numbers().0, 2);
    assert_eq!(
      counters.enter(Some(2), None, now).err(),
      Some(Full::TooMany)
    );
    drop(before);
    let other = counters.enter(Some(2), None, now).expect("room again");
    drop((inside, other));
    assert_eq!(counters.numbers(), (0, 4, 1));
  }
}
