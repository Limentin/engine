//! Anyone can write the address of somebody else on a UDP packet, and let us send the answers
//! there. A network that asks the same again and again is most likely such a victim: resolvers
//! remember what they heard.

use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

const PLACES: usize = 1 << 16;

pub struct SameAnswers {
  /// Nobody outside can know who shares a place.
  hasher: RandomState,
  /// The second in the upper half, and how many answers in the lower.
  places: Box<[AtomicU64]>,
}

impl Default for SameAnswers {
  fn default() -> Self {
    Self {
      hasher: RandomState::new(),
      places: (0..PLACES).map(|_| AtomicU64::new(0)).collect(),
    }
  }
}

impl SameAnswers {
  /// Whether this network may get one more answer of this kind in this second.
  pub fn may_pass(
    &self,
    client: IpAddr,
    what: impl std::hash::Hash,
    most: u32,
    second: u64,
  ) -> bool {
    let network = match client.to_canonical() {
      IpAddr::V4(address) => u128::from(address.to_bits() >> 8),
      IpAddr::V6(address) => address.to_bits() >> 72,
    };
    let hash = self.hasher.hash_one((network, what));
    let place = usize::try_from(hash % (1 << 16)).ok();
    let Some(place) = place.and_then(|place| self.places.get(place)) else {
      return true;
    };
    let second = second & 0xffff_ffff;
    let one_more = |seen: u64| match seen >> 32 == second {
      true if seen & 0xffff_ffff >= u64::from(most) => None,
      true => Some(seen + 1),
      false => Some(second << 32 | 1),
    };
    let (load, store) = (Ordering::Relaxed, Ordering::Relaxed);
    place.try_update(store, load, one_more).is_ok()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn a_network_gets_the_same_only_so_often() {
    let same = SameAnswers::default();
    let ip = |text: &str| text.parse::<IpAddr>().expect("an address");
    let passes = |client: &str, what: &str, second| {
      let one = |_: &i32| same.may_pass(ip(client), what, 5, second);
      (0..20).filter(one).count()
    };
    assert_eq!(passes("192.0.2.1", "www", 100), 5);
    assert_eq!(passes("192.0.2.200", "www", 100), 0, "the same network");
    assert_eq!(passes("192.0.2.1", "mail", 100), 5, "something else");
    assert_eq!(passes("192.0.3.1", "www", 100), 5, "another network");
    assert_eq!(passes("192.0.2.1", "www", 101), 5, "a second later");
    assert_eq!(passes("2001:db8:0:1::1", "www", 100), 5);
    assert_eq!(passes("2001:db8:0:2::1", "www", 100), 0, "the same /56");
  }
}
