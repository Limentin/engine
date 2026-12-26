use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use limentin_base::Name;
use limentin_config::Counter;
use limentin_expression::{Facts, Found};

use crate::keys::Keys;

/// How often something happened for each key, within the last seconds.
#[derive(Default)]
pub struct Counters(HashMap<Name, Arc<One>>);

struct One {
  window: Duration,
  entries: usize,
  keys: Keys<Window>,
}

/// Two windows, the running one and the one before. The older one counts for the part of it that is
/// still within the time.
#[derive(Clone, Copy)]
struct Window {
  start: Instant,
  now: u64,
  before: u64,
}

impl Counters {
  /// Counters with the same settings as before keep what they counted.
  #[must_use]
  pub fn new(counters: &[Counter], before: Option<&Self>) -> Self {
    let one = |counter: &Counter| {
      let known = before
        .and_then(|before| before.0.get(&counter.name))
        .filter(|one| one.window == counter.window && one.entries == counter.entries);
      let one = known.map_or_else(
        || {
          Arc::new(One {
            window: counter.window,
            entries: counter.entries,
            keys: Keys::new(counter.entries),
          })
        },
        Arc::clone,
      );
      (counter.name.clone(), one)
    };
    Self(counters.iter().map(one).collect())
  }

  /// Counts what `facts` say about one of the counters of the config.
  pub fn count_for(&self, all: &[Counter], name: &Name, facts: &impl Facts) {
    if let Some(counter) = all.iter().find(|counter| counter.name == *name) {
      let key = counter.by.fill(facts, &Found::default()).into_owned();
      self.count(name, &key, Instant::now());
    }
  }

  pub fn count(&self, name: &Name, key: &str, now: Instant) {
    let Some(one) = self.0.get(name) else { return };
    let new = || Window {
      start: now,
      now: 0,
      before: 0,
    };
    let old = |_: &Window, age| age > one.window * 2;
    one.keys.with(key, now, new, old, |window| {
      *window = window.moved_to(now, one.window);
      window.now += 1;
    });
  }

  #[must_use]
  pub fn read(&self, name: &Name, key: &str, now: Instant) -> u64 {
    let Some(one) = self.0.get(name) else {
      return 0;
    };
    let window = one.keys.look(key, |window| *window);
    window.map_or(0, |window| {
      window.moved_to(now, one.window).sum(now, one.window)
    })
  }
}

impl Window {
  fn moved_to(self, now: Instant, length: Duration) -> Self {
    let age = now.saturating_duration_since(self.start);
    if age < length {
      self
    } else if age < length * 2 {
      Self {
        start: self.start + length,
        now: 0,
        before: self.now,
      }
    } else {
      Self {
        start: now,
        now: 0,
        before: 0,
      }
    }
  }

  #[expect(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "an estimate between 0 and what was counted"
  )]
  fn sum(self, now: Instant, length: Duration) -> u64 {
    let age = now.saturating_duration_since(self.start);
    let still = 1.0 - (age.as_secs_f64() / length.as_secs_f64()).min(1.0);
    self.now + (self.before as f64 * still).round() as u64
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn forgets_what_is_too_long_ago() {
    let name = Name::try_from("logins").expect("a name");
    let counter = Counter {
      name: name.clone(),
      by: limentin_config::Template::parse("${client}").expect("a template"),
      window: Duration::from_secs(60),
      entries: 100,
    };
    let counters = Counters::new(std::slice::from_ref(&counter), None);
    let start = Instant::now();
    let after = |seconds| start + Duration::from_secs(seconds);
    for _ in 0..10 {
      counters.count(&name, "a", start);
    }
    for (seconds, wanted) in [(0, 10), (59, 10), (90, 5), (120, 0), (1000, 0)] {
      assert_eq!(
        counters.read(&name, "a", after(seconds)),
        wanted,
        "{seconds}"
      );
    }
    assert_eq!(counters.read(&name, "b", start), 0);
    let same = Counters::new(std::slice::from_ref(&counter), Some(&counters));
    assert_eq!(same.read(&name, "a", start), 10, "a reload keeps it");
  }
}
