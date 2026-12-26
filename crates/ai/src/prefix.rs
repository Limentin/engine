use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash};

/// Model servers keep what they have read in blocks too, of some tokens each.
const BLOCK: usize = 512;
/// Of one request. What comes after it doesn't change the choice any more.
const MOST_BLOCKS: usize = 512;
/// Servers that are remembered for one block.
const MOST_SERVERS: usize = 4;

/// The start of a request in blocks. Each hash stands for its block and everything before it.
#[derive(Clone, Debug, Default)]
pub struct Blocks(Vec<u64>);

/// Which server has read which beginnings of requests lately, and so probably has them in its cache.
pub struct Prefixes<S> {
  hasher: RandomState,
  /// Two generations: when the new one is full, the old one is forgotten.
  new: HashMap<u64, Vec<S>>,
  old: HashMap<u64, Vec<S>>,
  most: usize,
}

impl<S: Copy + Eq + Hash> Prefixes<S> {
  /// Remembers between `most` and twice as many blocks.
  #[must_use]
  pub fn new(most: usize) -> Self {
    Self {
      hasher: RandomState::new(),
      new: HashMap::new(),
      old: HashMap::new(),
      most,
    }
  }

  /// `parts` in the order in which a model reads them.
  pub fn blocks<'a>(&self, parts: impl IntoIterator<Item = &'a str>) -> Blocks {
    let mut blocks = Vec::new();
    let mut before = 0_u64;
    for part in parts {
      for block in part.as_bytes().chunks(BLOCK) {
        if blocks.len() >= MOST_BLOCKS {
          return Blocks(blocks);
        }
        before = self.hasher.hash_one((before, block));
        blocks.push(before);
      }
    }
    Blocks(blocks)
  }

  /// The part of a request that a server has read before, from 0 to 1.
  #[must_use]
  #[expect(clippy::cast_precision_loss, reason = "there are few blocks")]
  pub fn cached(&self, blocks: &Blocks, server: S) -> f64 {
    let has = |hash: &&u64| {
      let mut places = [self.new.get(*hash), self.old.get(*hash)].into_iter();
      places.any(|servers| servers.is_some_and(|servers| servers.contains(&server)))
    };
    let known = blocks.0.iter().take_while(has).count();
    known as f64 / blocks.0.len().max(1) as f64
  }

  pub fn learn(&mut self, blocks: &Blocks, server: S) {
    for hash in &blocks.0 {
      if self.new.len() >= self.most && !self.new.contains_key(hash) {
        self.old = std::mem::take(&mut self.new);
      }
      let servers = self.new.entry(*hash).or_default();
      if !servers.contains(&server) {
        if servers.len() >= MOST_SERVERS {
          servers.remove(0);
        }
        servers.push(server);
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn is_about(value: f64, expected: f64) -> bool {
    (value - expected).abs() < 0.01
  }

  #[test]
  fn the_same_start_is_found_on_the_server_that_read_it() {
    let mut prefixes = Prefixes::new(100);
    let (system, rest) = ("s".repeat(BLOCK * 3), "r".repeat(BLOCK));
    let first = prefixes.blocks([system.as_str(), "hello"]);
    prefixes.learn(&first, 1);
    assert!(is_about(prefixes.cached(&first, 1), 1.0));
    assert!(is_about(prefixes.cached(&first, 2), 0.0));
    let second = prefixes.blocks([system.as_str(), rest.as_str()]);
    assert!(is_about(prefixes.cached(&second, 1), 0.75));
    // The same text after another start is another text.
    let third = prefixes.blocks(["x", system.as_str()]);
    assert!(is_about(prefixes.cached(&third, 1), 0.0));
    assert!(is_about(prefixes.cached(&prefixes.blocks([]), 1), 0.0));
  }

  #[test]
  fn old_ones_are_forgotten_and_there_is_a_limit() {
    let mut prefixes = Prefixes::new(100);
    let first = prefixes.blocks(["first"]);
    prefixes.learn(&first, 1);
    for number in 0..1000 {
      let text = number.to_string();
      let blocks = prefixes.blocks([text.as_str()]);
      prefixes.learn(&blocks, 1);
      assert!(prefixes.new.len() + prefixes.old.len() <= 200);
    }
    assert!(is_about(prefixes.cached(&first, 1), 0.0));
    let long = "a".repeat(BLOCK * (MOST_BLOCKS + 9));
    assert_eq!(prefixes.blocks([long.as_str()]).0.len(), MOST_BLOCKS);
  }
}
