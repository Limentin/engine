use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

use crate::Name;

/// Something for each of some names. It finds them several times faster than the usual map, which is
/// made for keys that a stranger chooses. Names come from the config, and nobody else.
pub type Names<T> = HashMap<Name, T, BuildHasherDefault<NameHasher>>;

/// Eight bytes at a time, as the Rust compiler does it for its own tables.
#[derive(Default)]
pub struct NameHasher(u64);

const SPREAD: u64 = 0x517c_c1b7_2722_0a95;

impl NameHasher {
  fn add(&mut self, piece: u64) {
    self.0 = (self.0.rotate_left(5) ^ piece).wrapping_mul(SPREAD);
  }
}

impl Hasher for NameHasher {
  fn write(&mut self, bytes: &[u8]) {
    let (pieces, rest) = bytes.as_chunks::<8>();
    for piece in pieces {
      self.add(u64::from_le_bytes(*piece));
    }
    let last = rest
      .iter()
      .fold(0, |last, byte| last << 8 | u64::from(*byte));
    self.add(last);
  }

  fn finish(&self) -> u64 {
    // The map looks at the first bits and at the last ones.
    self.0 ^ (self.0 >> 32)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn finds_each_name_again() {
    let name = |number: u32| Name::try_from(format!("server-{number}").as_str()).expect("a name");
    let names: Names<u32> = (0..1000).map(|number| (name(number), number)).collect();
    assert_eq!(names.len(), 1000);
    assert!((0..1000).all(|number| names.get(&name(number)) == Some(&number)));
    assert_eq!(names.get(&name(1000)), None);
  }
}
