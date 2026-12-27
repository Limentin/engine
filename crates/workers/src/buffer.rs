//! Memory for bytes on their way. A thread uses the same pieces again and again, and a connection
//! has none while it waits, so that many of them can wait at the same time.

use std::cell::RefCell;

/// Of a new buffer, in bytes.
const SIZE: usize = 16 * 1024;
/// Of one for a long body.
const LARGE: usize = 64 * 1024;
/// What each thread keeps for the next one who needs some.
const MOST_KEPT: usize = 64;
const MOST_LARGE_KEPT: usize = 128;

thread_local! {
  static KEPT: RefCell<[Vec<Vec<u8>>; 2]> = const { RefCell::new([Vec::new(), Vec::new()]) };
}

/// Bytes that came and that nobody has used yet.
#[derive(Default)]
pub struct Buffer {
  /// Empty while there is nothing to keep.
  memory: Vec<u8>,
  start: usize,
  end: usize,
  is_large: bool,
}

impl Buffer {
  /// For what may be long.
  pub fn large() -> Self {
    let mut buffer = Self::default();
    buffer.is_large = true;
    buffer
  }

  pub fn bytes(&self) -> &[u8] {
    self.memory.get(self.start..self.end).unwrap_or_default()
  }

  pub fn bytes_mut(&mut self) -> &mut [u8] {
    self
      .memory
      .get_mut(self.start..self.end)
      .unwrap_or_default()
  }

  pub fn is_empty(&self) -> bool {
    self.start == self.end
  }

  /// The first `count` bytes have been used.
  pub fn used(&mut self, count: usize) {
    self.start = self.start.saturating_add(count).min(self.end);
    if self.is_empty() {
      (self.start, self.end) = (0, 0);
    }
  }

  /// Takes the first `count` bytes out, with the memory in which they are. The others are gone.
  pub fn split_off(&mut self, count: usize) -> Self {
    let mut empty = Self::default();
    empty.is_large = self.is_large;
    let mut part = std::mem::replace(self, empty);
    part.end = part.start.saturating_add(count).min(part.end);
    part
  }

  /// Room for more. There is none once everything is full.
  pub fn room(&mut self) -> &mut [u8] {
    if self.memory.is_empty() {
      self.memory = take(self.is_large);
    }
    self.memory.get_mut(self.end..).unwrap_or_default()
  }

  /// So many bytes were put into the room.
  pub fn came(&mut self, count: usize) {
    self.end = self.end.saturating_add(count).min(self.memory.len());
  }

  /// Makes sure that `size` bytes have room from the first one that isn't used.
  pub fn make_room(&mut self, size: usize) {
    if self.start > 0 {
      self.memory.copy_within(self.start..self.end, 0);
      (self.start, self.end) = (0, self.end - self.start);
    }
    if self.memory.is_empty() {
      self.memory = take(self.is_large);
    }
    if self.memory.len() < size {
      self.memory.resize(size, 0);
    }
  }

  pub fn is_full(&self) -> bool {
    !self.memory.is_empty() && self.end == self.memory.len()
  }

  pub fn add(&mut self, bytes: &[u8]) {
    let end = self.end + bytes.len();
    if self.memory.len() < end {
      if self.memory.is_empty() {
        self.memory = take(self.is_large);
      }
      if self.memory.len() < end {
        self.memory.resize(end.next_power_of_two(), 0);
      }
    }
    if let Some(room) = self.memory.get_mut(self.end..end) {
      room.copy_from_slice(bytes);
      self.end = end;
    }
  }

  /// Gives the memory back if there is nothing in it.
  pub fn let_go(&mut self) {
    if self.is_empty() && !self.memory.is_empty() {
      give_back(std::mem::take(&mut self.memory));
      (self.start, self.end) = (0, 0);
    }
  }
}

/// For somebody who keeps them for a while and doesn't want a copy.
impl AsRef<[u8]> for Buffer {
  fn as_ref(&self) -> &[u8] {
    self.bytes()
  }
}

impl Drop for Buffer {
  fn drop(&mut self) {
    if !self.memory.is_empty() {
      give_back(std::mem::take(&mut self.memory));
    }
  }
}

fn take(is_large: bool) -> Vec<u8> {
  let (kind, size) = if is_large { (1, LARGE) } else { (0, SIZE) };
  let kept = KEPT.try_with(|kept| kept.borrow_mut().get_mut(kind)?.pop());
  kept.ok().flatten().unwrap_or_else(|| vec![0; size])
}

fn give_back(memory: Vec<u8>) {
  let (kind, most) = match memory.len() {
    SIZE => (0, MOST_KEPT),
    LARGE => (1, MOST_LARGE_KEPT),
    // It had to grow, which is rare.
    _ => return,
  };
  // While a thread ends, there is nothing to keep it in.
  let _ = KEPT.try_with(|kept| {
    if let Some(kept) = kept.borrow_mut().get_mut(kind)
      && kept.len() < most
    {
      kept.push(memory);
    }
  });
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn keeps_what_is_not_used_yet() {
    let mut buffer = Buffer::default();
    assert!(buffer.is_empty() && !buffer.is_full());
    buffer.room()[..5].copy_from_slice(b"hello");
    buffer.came(5);
    buffer.used(2);
    assert_eq!(buffer.bytes(), b"llo");
    buffer.make_room(100_000);
    assert_eq!(buffer.bytes(), b"llo");
    assert!(buffer.room().len() >= 99_997);
    buffer.used(100);
    assert!(buffer.is_empty());
  }

  #[test]
  fn takes_more_than_it_has_room_for() {
    let mut buffer = Buffer::default();
    let long = vec![7; SIZE * 3];
    buffer.add(b"x");
    buffer.add(&long);
    assert_eq!(buffer.bytes().len(), long.len() + 1);
    assert!(buffer.bytes().ends_with(&long));
  }

  #[test]
  fn its_bytes_can_leave_with_their_memory() {
    let mut buffer = Buffer::large();
    buffer.add(b"hello");
    buffer.used(1);
    let part = buffer.split_off(3);
    assert_eq!(part.as_ref(), b"ell");
    assert!(buffer.is_empty() && buffer.memory.is_empty());
    assert_eq!(buffer.room().len(), LARGE);
  }

  #[test]
  fn an_empty_one_gives_its_memory_back() {
    let mut buffer = Buffer::default();
    buffer.add(b"x");
    buffer.let_go();
    assert_eq!(buffer.bytes(), b"x");
    buffer.used(1);
    buffer.let_go();
    assert!(buffer.memory.is_empty());
    let kept = KEPT.with(|kept| kept.borrow()[0].len());
    assert!((1..=MOST_KEPT).contains(&kept));
  }
}
