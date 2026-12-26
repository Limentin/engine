use std::fmt;
use std::net::IpAddr;

use crate::is_public;

/// A range of addresses, such as `10.0.0.0/8`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Network {
  address: IpAddr,
  prefix: u8,
}

impl Network {
  /// `10.0.0.0/8`, or one address. `None` if it is neither, or has bits set after the prefix.
  #[must_use]
  pub fn parse(text: &str) -> Option<Self> {
    let (address, prefix) = match text.split_once('/') {
      Some((address, prefix)) => (address, Some(prefix)),
      None => (text, None),
    };
    let address: IpAddr = address.parse().ok()?;
    let longest = if address.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
      Some(text) => text.parse().ok().filter(|prefix| *prefix <= longest)?,
      None => longest,
    };
    let network = Self { address, prefix };
    (network.cut(address) == bits(address)).then_some(network)
  }

  /// An IPv4 client of an IPv6 socket counts as IPv4.
  #[must_use]
  pub fn contains(&self, client: IpAddr) -> bool {
    let client = client.to_canonical();
    client.is_ipv4() == self.address.is_ipv4() && self.cut(client) == bits(self.address)
  }

  /// Whether neither its first nor its last address is on the internet.
  #[must_use]
  pub fn is_private(&self) -> bool {
    let first = bits(self.address);
    let width = if self.address.is_ipv4() { 32 } else { 128 };
    let rest = u32::from(width - self.prefix.min(width));
    let last = first | 1_u128.checked_shl(rest).unwrap_or(0).wrapping_sub(1);
    let of = |bits: u128| match self.address {
      IpAddr::V4(_) => IpAddr::V4(u32::try_from(bits).unwrap_or(0).into()),
      IpAddr::V6(_) => IpAddr::V6(bits.into()),
    };
    !is_public(of(first)) && !is_public(of(last)) && self.prefix > 0
  }

  /// Whether it is every address of its kind.
  #[must_use]
  pub fn is_everything(&self) -> bool {
    self.prefix == 0
  }

  /// Whether all of `other` is in it too.
  #[must_use]
  pub fn covers(&self, other: &Self) -> bool {
    self.prefix <= other.prefix && self.contains(other.address)
  }

  /// Its first address and the length of its prefix, with IPv4 as a part of IPv6.
  #[must_use]
  pub fn in_ipv6(&self) -> (u128, u8) {
    let length = if self.address.is_ipv4() {
      self.prefix + 96
    } else {
      self.prefix
    };
    (Self::first_in_ipv6(self.address, length), length)
  }

  /// The first address of the network of this length around an address, in the same way.
  #[must_use]
  pub fn first_in_ipv6(address: IpAddr, length: u8) -> u128 {
    let bits = match address.to_canonical() {
      IpAddr::V4(address) => address.to_ipv6_mapped().to_bits(),
      IpAddr::V6(address) => address.to_bits(),
    };
    let away = u32::from(128 - length.min(128));
    bits
      .checked_shr(away)
      .and_then(|kept| kept.checked_shl(away))
      .unwrap_or(0)
  }

  /// The address with everything after the prefix set to zero.
  fn cut(&self, address: IpAddr) -> u128 {
    let width = if address.is_ipv4() { 32 } else { 128 };
    let away = u32::from(width - self.prefix.min(width));
    bits(address)
      .checked_shr(away)
      .and_then(|kept| kept.checked_shl(away))
      .unwrap_or(0)
  }
}

impl fmt::Display for Network {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{}/{}", self.address, self.prefix)
  }
}

fn bits(address: IpAddr) -> u128 {
  match address {
    IpAddr::V4(address) => u128::from(address.to_bits()),
    IpAddr::V6(address) => address.to_bits(),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn within(network: &str, client: &str) -> bool {
    let network = Network::parse(network).expect("a network");
    network.contains(client.parse().expect("an address"))
  }

  #[test]
  fn contains_its_own_addresses_only() {
    assert!(within("10.0.0.0/8", "10.255.0.1"));
    assert!(!within("10.0.0.0/8", "11.0.0.1"));
    assert!(within("10.1.2.3", "10.1.2.3"));
    assert!(!within("10.1.2.3", "10.1.2.4"));
    assert!(within("0.0.0.0/0", "1.2.3.4"));
    assert!(within("fd00::/8", "fd12::1"));
    assert!(within("::/0", "fd12::1"));
  }

  #[test]
  fn keeps_ipv4_and_ipv6_apart_except_mapped_addresses() {
    assert!(!within("::/0", "1.2.3.4"));
    assert!(!within("0.0.0.0/0", "::1"));
    assert!(within("10.0.0.0/8", "::ffff:10.0.0.1"));
  }

  #[test]
  fn knows_what_is_private_and_what_covers_what() {
    let network = |text: &str| Network::parse(text).expect("a network");
    for private in ["10.1.0.0/16", "127.0.0.1", "fd00::/8", "169.254.169.254"] {
      assert!(network(private).is_private(), "{private}");
    }
    for other in ["1.0.0.0/8", "0.0.0.0/0", "::/0", "192.0.0.0/8", "2606::/16"] {
      assert!(!network(other).is_private(), "{other}");
    }
    assert!(network("::/0").is_everything());
    assert!(network("10.0.0.0/8").covers(&network("10.1.0.0/16")));
    assert!(!network("10.1.0.0/16").covers(&network("10.0.0.0/8")));
    assert!(!network("0.0.0.0/0").covers(&network("::1")));
  }

  #[test]
  fn refuses_what_is_no_network() {
    for text in [
      "",
      "10.0.0.0/33",
      "10.0.0.1/8",
      "a/8",
      "10.0.0.0/",
      "::/129",
    ] {
      assert_eq!(Network::parse(text), None, "{text:?}");
    }
  }
}
