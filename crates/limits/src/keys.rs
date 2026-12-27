use std::borrow::Cow;
use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// Threads rarely want the same part at the same time.
const PARTS: usize = 32;
/// A longer key is kept as its hash.
const LONGEST: usize = 256;
/// How many keys are looked at to find one that can go.
const LOOK_AT: usize = 16;

/// Clients choose some keys, and many long ones would fill the memory. All gateways of a cluster
/// make the same of a key.
fn short(key: &str) -> Cow<'_, str> {
  if key.len() <= LONGEST {
    return Cow::Borrowed(key);
  }
  let hash = Sha256::digest(key.as_bytes());
  Cow::Owned(hash.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Something for each key, for a limited number of keys. Anyone can come with a new key, so when it
/// is full, one that wasn't used for a while makes room.
pub struct Keys<V> {
  parts: Vec<Mutex<HashMap<String, Entry<V>>>>,
  hasher: RandomState,
  most_per_part: usize,
}

struct Entry<V> {
  value: V,
  used: Instant,
}

/// The keys with something that the other gateways don't know yet. Without others, it costs nothing.
#[derive(Default)]
pub struct Unsaid {
  is_on: AtomicBool,
  keys: Mutex<Vec<String>>,
}

impl Unsaid {
  pub fn start(&self) {
    self.is_on.store(true, Ordering::Relaxed);
  }

  /// `count` belongs to the key, and is locked with it.
  pub fn count(&self, key: &str, count: &mut u32) {
    if !self.is_on.load(Ordering::Relaxed) {
      return;
    }
    if *count == 0 {
      let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
      keys.push(short(key).into_owned());
    }
    *count = count.saturating_add(1);
  }

  pub fn take(&self) -> Vec<String> {
    std::mem::take(&mut *self.keys.lock().unwrap_or_else(PoisonError::into_inner))
  }
}

impl<V> Keys<V> {
  #[must_use]
  pub fn new(most: usize) -> Self {
    Self {
      parts: std::iter::repeat_with(Mutex::default).take(PARTS).collect(),
      hasher: RandomState::new(),
      most_per_part: most.div_ceil(PARTS).max(1),
    }
  }

  /// Works with the value of a key, and makes one if there is none. `may_go` says whether a value
  /// is worth nothing any more.
  pub fn with<R>(
    &self,
    key: &str,
    now: Instant,
    new: impl FnOnce() -> V,
    may_go: impl Fn(&V, Duration) -> bool,
    work: impl FnOnce(&mut V) -> R,
  ) -> Option<R> {
    let key = &*short(key);
    let mut part = self.part(key)?;
    if let Some(entry) = part.get_mut(key) {
      entry.used = now;
      return Some(work(&mut entry.value));
    }
    if part.len() >= self.most_per_part {
      let age = |entry: &Entry<V>| now.saturating_duration_since(entry.used);
      part.retain(|_, entry| !may_go(&entry.value, age(entry)));
      while part.len() >= self.most_per_part {
        // The order in the map is random, so these few are too.
        let oldest = part
          .iter()
          .take(LOOK_AT)
          .min_by_key(|(_, entry)| entry.used)
          .map(|(key, _)| key.clone())?;
        part.remove(&oldest);
      }
    }
    let mut value = new();
    let result = work(&mut value);
    part.insert(key.to_owned(), Entry { value, used: now });
    Some(result)
  }

  pub fn look<R>(&self, key: &str, work: impl FnOnce(&V) -> R) -> Option<R> {
    let key = &*short(key);
    self.part(key)?.get(key).map(|entry| work(&entry.value))
  }

  /// Changes the value of a key that is there, without counting that as a use.
  pub fn change<R>(&self, key: &str, work: impl FnOnce(&mut V) -> R) -> Option<R> {
    let key = &*short(key);
    self
      .part(key)?
      .get_mut(key)
      .map(|entry| work(&mut entry.value))
  }

  /// Looks at all of them, in no order.
  pub fn each(&self, mut work: impl FnMut(&str, &V)) {
    for part in &self.parts {
      let part = part.lock().unwrap_or_else(PoisonError::into_inner);
      for (key, entry) in part.iter() {
        work(key, &entry.value);
      }
    }
  }

  fn part(&self, key: &str) -> Option<std::sync::MutexGuard<'_, HashMap<String, Entry<V>>>> {
    let parts = u64::try_from(self.parts.len()).ok()?;
    let number = usize::try_from(self.hasher.hash_one(key).checked_rem(parts)?).ok()?;
    let part = self.parts.get(number)?;
    Some(part.lock().unwrap_or_else(PoisonError::into_inner))
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn never_holds_more_than_it_may_and_keeps_the_busy_ones() {
    let keys: Keys<u32> = Keys::new(320);
    let start = Instant::now();
    let add = |key: &str, now| keys.with(key, now, || 0, |_, _| false, |count| *count += 1);
    for number in 0..10_000 {
      let now = start + Duration::from_millis(number);
      add(&format!("stranger {number}"), now);
      add("regular", now);
    }
    let all: usize = keys
      .parts
      .iter()
      .map(|part| part.lock().expect("a lock").len())
      .sum();
    assert!(all <= 320, "{all}");
    assert_eq!(keys.look("regular", |count| *count), Some(10_000));
  }

  /// Many keys come from a header, which can be nearly as long as a whole head.
  #[test]
  fn a_client_cant_fill_the_memory_with_long_keys() {
    let keys: Keys<u32> = Keys::new(320);
    let now = Instant::now();
    let add = |key: &str| keys.with(key, now, || 0, |_, _| false, |count| *count += 1);
    let long = "x".repeat(50_000);
    let other = format!("{long}y");
    add(&long);
    add(&long);
    add(&other);
    assert_eq!(keys.look(&long, |count| *count), Some(2));
    assert_eq!(keys.look(&other, |count| *count), Some(1));
    assert_eq!(keys.change(&other, |count| *count), Some(1));
    keys.each(|key, _| assert!(key.len() <= LONGEST, "{} bytes", key.len()));

    // What the other gateways hear leads to the same.
    let unsaid = Unsaid::default();
    unsaid.start();
    unsaid.count(&long, &mut 0);
    let [said] = &unsaid.take()[..] else {
      panic!("one key");
    };
    assert!(said.len() <= LONGEST);
    assert_eq!(keys.look(said, |count| *count), Some(2));
  }
}
