//! The head of a message, taken apart.

/// Names and values, one after the other in one piece of memory.
#[derive(Default)]
pub struct Fields {
  text: Vec<u8>,
  all: Vec<Ends>,
  /// How much more may come, as the standard counts it.
  room: usize,
  is_too_long: bool,
}

/// Where a name begins and ends. Its value begins there.
#[derive(Clone, Copy)]
struct Ends {
  name: u32,
  value: u32,
  end: u32,
}

/// What the standard counts for a header in addition to its letters.
pub const EXTRA: usize = 32;

impl Fields {
  #[must_use]
  pub fn new(most: usize) -> Self {
    Self {
      text: Vec::with_capacity(512),
      all: Vec::with_capacity(16),
      room: most,
      is_too_long: false,
    }
  }

  /// Adds a header whose texts are made by `name` and `value`.
  /// # Errors
  /// Those of the two.
  pub fn add_with<E>(
    &mut self,
    name: impl FnOnce(&mut Vec<u8>) -> Result<(), E>,
    value: impl FnOnce(&mut Vec<u8>) -> Result<(), E>,
  ) -> Result<(), E> {
    let start = self.text.len();
    name(&mut self.text)?;
    let middle = self.text.len();
    value(&mut self.text)?;
    let size = self.text.len() - start + EXTRA;
    match self.room.checked_sub(size) {
      Some(room) if !self.is_too_long => self.room = room,
      _ => {
        self.is_too_long = true;
        self.text.truncate(start);
        return Ok(());
      }
    }
    let number = |at: usize| u32::try_from(at).unwrap_or(u32::MAX);
    self.all.push(Ends {
      name: number(start),
      value: number(middle),
      end: number(self.text.len()),
    });
    Ok(())
  }

  pub fn add(&mut self, name: &[u8], value: &[u8]) {
    let put = |text: &[u8], to: &mut Vec<u8>| {
      to.extend_from_slice(text);
      Ok::<(), std::convert::Infallible>(())
    };
    let Ok(()) = self.add_with(|to| put(name, to), |to| put(value, to));
  }

  fn pick(&self, ends: Ends) -> (&[u8], &[u8]) {
    let text = |from: u32, to: u32| {
      let text = self.text.get(from as usize..to as usize);
      text.unwrap_or_default()
    };
    (text(ends.name, ends.value), text(ends.value, ends.end))
  }

  pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
    self.all.iter().map(|ends| self.pick(*ends))
  }

  #[must_use]
  pub fn len(&self) -> usize {
    self.all.len()
  }

  #[must_use]
  pub fn is_empty(&self) -> bool {
    self.all.is_empty()
  }

  /// Whether something didn't fit. It isn't here then.
  #[must_use]
  pub fn is_too_long(&self) -> bool {
    self.is_too_long
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn keeps_names_and_values_in_their_order() {
    let mut fields = Fields::new(1000);
    fields.add(b"a", b"1");
    fields.add(b"b", b"");
    let all: Vec<_> = fields.iter().collect();
    assert_eq!(all, [(&b"a"[..], &b"1"[..]), (b"b", b"")]);
    assert!(!fields.is_too_long());
  }

  #[test]
  fn takes_no_more_than_it_has_room_for() {
    let mut fields = Fields::new(2 * (EXTRA + 2));
    fields.add(b"a", b"1");
    fields.add(b"b", b"2");
    assert!(!fields.is_too_long());
    fields.add(b"c", b"");
    assert!(fields.is_too_long());
    assert_eq!(fields.len(), 2);
  }
}
