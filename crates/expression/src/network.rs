use std::net::IpAddr;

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
