use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use limentin_base::Name;
use limentin_config::Counter;
use limentin_expression::{Facts, Found};

use crate::keys::{Keys, Unsaid};

/// How often something happened for each key, within the last seconds.
#[derive(Default)]
pub struct Counters(HashMap<Name, Arc<One>>);

struct One {
  window: Duration,
  entries: usize,
  keys: Keys<Counted>,
  unsaid: Unsaid,
}

#[derive(Clone, Copy)]
struct Counted {
  window: Window,
  /// What the other gateways don't know of yet.
  unsaid: u32,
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
            unsaid: Unsaid::default(),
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
    if let Some(one) = self.0.get(name) {
      one.add(key, 1, now, |counted| {
        one.unsaid.count(key, &mut counted.unsaid)
      });
    }
  }

  /// From now on, it remembers what `news` has to say.
  pub fn share(&self) {
    self.0.values().for_each(|one| one.unsaid.start());
  }

  /// What was counted since the last time, for the other gateways: counter, key and count.
  #[must_use]
  pub fn news(&self) -> Vec<(Name, String, u32)> {
    let mut news = Vec::new();
    for (name, one) in &self.0 {
      for key in one.unsaid.take() {
        let count = one
          .keys
          .change(&key, |counted| std::mem::take(&mut counted.unsaid));
        let count = count.filter(|count| *count > 0);
        news.extend(count.map(|count| (name.clone(), key, count)));
      }
    }
    news
  }

  /// Another gateway counted this.
  pub fn hear(&self, name: &Name, key: &str, count: u32, now: Instant) {
    if let Some(one) = self.0.get(name) {
      one.add(key, u64::from(count), now, |_| ());
    }
  }

  #[must_use]
  pub fn read(&self, name: &Name, key: &str, now: Instant) -> u64 {
    let Some(one) = self.0.get(name) else {
      return 0;
    };
    let window = one.keys.look(key, |counted| counted.window);
    window.map_or(0, |window| {
      window.moved_to(now, one.window).sum(now, one.window)
    })
  }
}

impl One {
  fn add(&self, key: &str, count: u64, now: Instant, also: impl FnOnce(&mut Counted)) {
    let new = || Counted {
      window: Window {
        start: now,
        now: 0,
        before: 0,
      },
      unsaid: 0,
    };
    let old = |_: &Counted, age| age > self.window * 2;
    self.keys.with(key, now, new, old, |counted| {
      counted.window = counted.window.moved_to(now, self.window);
      counted.window.now += count;
      also(counted);
    });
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

  #[test]
  fn two_gateways_count_together() {
    let name = Name::try_from("logins").expect("a name");
    let counter = Counter {
      name: name.clone(),
      by: limentin_config::Template::parse("${client}").expect("a template"),
      window: Duration::from_secs(60),
      entries: 100,
    };
    let new = || Counters::new(std::slice::from_ref(&counter), None);
    let (one, other) = (new(), new());
    one.share();
    other.share();
    let now = Instant::now();
    for _ in 0..3 {
      one.count(&name, "a", now);
    }
    other.count(&name, "a", now);
    let tell = |from: &Counters, to: &Counters| {
      let news = from.news();
      for (name, key, count) in &news {
        to.hear(name, key, *count, now);
      }
      news.len()
    };
    assert_eq!((tell(&one, &other), tell(&other, &one)), (1, 1));
    assert_eq!(
      (one.read(&name, "a", now), other.read(&name, "a", now)),
      (4, 4)
    );
    assert_eq!(
      tell(&one, &other),
      0,
      "what somebody else counted is no news"
    );
  }
}
