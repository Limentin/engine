use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

const LONGEST_KEY: usize = 1024;
const LONGEST_VALUE: usize = 64 * 1024;

/// What the copies of a plugin know together. When it is full, the entries that were written first
/// go first.
#[derive(Default)]
pub struct Table(Mutex<Inside>);

#[derive(Default)]
struct Inside {
  entries: HashMap<String, Entry>,
  /// By the time of writing.
  order: BTreeMap<u64, String>,
  next: u64,
}

struct Entry {
  value: Vec<u8>,
  until: Option<Instant>,
  place: u64,
}

fn end(milliseconds: u32, now: Instant) -> Option<Instant> {
  let time = Duration::from_millis(u64::from(milliseconds));
  (milliseconds > 0).then(|| now.checked_add(time)).flatten()
}

impl Inside {
  fn read(&self, key: &str, now: Instant) -> Option<&Entry> {
    let entry = self.entries.get(key)?;
    entry.until.is_none_or(|until| now < until).then_some(entry)
  }

  fn remove(&mut self, key: &str) {
    if let Some(entry) = self.entries.remove(key) {
      self.order.remove(&entry.place);
    }
  }

  fn write(&mut self, key: &str, value: Vec<u8>, until: Option<Instant>, most: usize) {
    self.remove(key);
    while self.entries.len() >= most
      && let Some((_, oldest)) = self.order.pop_first()
    {
      self.entries.remove(&oldest);
    }
    let place = self.next;
    self.next += 1;
    self.order.insert(place, key.to_owned());
    let entry = Entry {
      value,
      until,
      place,
    };
    self.entries.insert(key.to_owned(), entry);
  }
}

impl Table {
  fn lock(&self) -> MutexGuard<'_, Inside> {
    self.0.lock().unwrap_or_else(PoisonError::into_inner)
  }

  pub fn get(&self, key: &str, now: Instant) -> Option<Vec<u8>> {
    self.lock().read(key, now).map(|entry| entry.value.clone())
  }

  pub fn set(
    &self,
    key: &str,
    value: Vec<u8>,
    milliseconds: u32,
    now: Instant,
    most: usize,
  ) -> Result<(), String> {
    check(key, value.len())?;
    let until = end(milliseconds, now);
    self.lock().write(key, value, until, most);
    Ok(())
  }

  pub fn add(
    &self,
    key: &str,
    more: i64,
    milliseconds: u32,
    now: Instant,
    most: usize,
  ) -> Result<i64, String> {
    check(key, 0)?;
    let mut inside = self.lock();
    let (old, until) = match inside.read(key, now) {
      None => (0, end(milliseconds, now)),
      Some(entry) => {
        let text = std::str::from_utf8(&entry.value).ok();
        let number = text.and_then(|text| text.parse().ok());
        (number.ok_or("the entry is not a number")?, entry.until)
      }
    };
    let new = i64::saturating_add(old, more);
    inside.write(key, new.to_string().into_bytes(), until, most);
    Ok(new)
  }

  pub fn remove(&self, key: &str) {
    self.lock().remove(key);
  }

  pub fn len(&self) -> usize {
    self.lock().entries.len()
  }
}

fn check(key: &str, length: usize) -> Result<(), String> {
  if key.len() > LONGEST_KEY {
    return Err(format!("a key has at most {LONGEST_KEY} bytes"));
  }
  if length > LONGEST_VALUE {
    return Err(format!("a value has at most {LONGEST_VALUE} bytes"));
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn entries_end_with_their_time() {
    let (table, now) = (Table::default(), Instant::now());
    table.set("a", b"1".to_vec(), 100, now, 9).expect("set");
    table.set("b", b"2".to_vec(), 0, now, 9).expect("set");
    let later = now + Duration::from_millis(100);
    assert_eq!(table.get("a", now).as_deref(), Some(&b"1"[..]));
    assert_eq!(table.get("a", later), None);
    assert_eq!(table.get("b", later).as_deref(), Some(&b"2"[..]));
  }

  #[test]
  fn the_oldest_go_when_it_is_full() {
    let (table, now) = (Table::default(), Instant::now());
    for key in ["a", "b", "a", "c"] {
      table.set(key, Vec::new(), 0, now, 2).expect("set");
    }
    assert_eq!(table.len(), 2);
    assert!(table.get("b", now).is_none());
    assert!(table.get("a", now).is_some());
    table.remove("a");
    assert_eq!(table.len(), 1);
  }

  #[test]
  fn numbers_begin_at_zero_and_keep_their_end() {
    let (table, now) = (Table::default(), Instant::now());
    assert_eq!(table.add("n", 2, 100, now, 9), Ok(2));
    let later = now + Duration::from_millis(60);
    assert_eq!(table.add("n", 3, 100, later, 9), Ok(5));
    let much_later = now + Duration::from_millis(100);
    assert_eq!(table.add("n", -1, 100, much_later, 9), Ok(-1));
    table.set("x", b"text".to_vec(), 0, now, 9).expect("set");
    assert!(table.add("x", 1, 0, now, 9).is_err());
  }

  #[test]
  fn long_ones_are_refused() {
    let (table, now) = (Table::default(), Instant::now());
    let long = "x".repeat(LONGEST_KEY + 1);
    assert!(table.set(&long, Vec::new(), 0, now, 9).is_err());
    assert!(table.add(&long, 1, 0, now, 9).is_err());
    let value = vec![0; LONGEST_VALUE + 1];
    assert!(table.set("a", value, 0, now, 9).is_err());
  }
}
