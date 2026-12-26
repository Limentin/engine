use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Networks that aren't the internet, from the registry of special addresses
/// (<https://www.iana.org/assignments/iana-ipv4-special-registry>) and for multicast. The last one
/// is where Azure answers its virtual machines, although it looks like any address.
const NOT_PUBLIC: [([u8; 4], u32); 18] = [
  ([0, 0, 0, 0], 8),
  ([10, 0, 0, 0], 8),
  ([100, 64, 0, 0], 10),
  ([127, 0, 0, 0], 8),
  ([169, 254, 0, 0], 16),
  ([172, 16, 0, 0], 12),
  ([192, 0, 0, 0], 24),
  ([192, 0, 2, 0], 24),
  ([192, 31, 196, 0], 24),
  ([192, 52, 193, 0], 24),
  ([192, 88, 99, 0], 24),
  ([192, 168, 0, 0], 16),
  ([192, 175, 48, 0], 24),
  ([198, 18, 0, 0], 15),
  ([198, 51, 100, 0], 24),
  ([203, 0, 113, 0], 24),
  ([224, 0, 0, 0], 3),
  ([168, 63, 129, 16], 32),
];

/// The same for IPv6, inside of `2000::/3`. Everything outside of that isn't the internet either.
/// `2002::/16` has IPv4 addresses inside, and nobody uses it any more.
const NOT_PUBLIC_IPV6: [(u128, u32); 5] = [
  (0x2001_0000 << 96, 23),
  (0x2001_0db8 << 96, 32),
  (0x2002_0000 << 96, 16),
  (0x2620_004f_8000 << 80, 48),
  (0x3fff_0000 << 96, 20),
];

/// Whether an address is somewhere on the internet, and not on this computer, in a private network,
/// or where a cloud tells its machines their secrets.
#[must_use]
pub fn is_public(address: IpAddr) -> bool {
  match address.to_canonical() {
    IpAddr::V4(address) => is_public_ipv4(address),
    IpAddr::V6(address) => is_public_ipv6(address),
  }
}

fn is_public_ipv4(address: Ipv4Addr) -> bool {
  let bits = address.to_bits();
  let is_in = |(network, prefix): &([u8; 4], u32)| {
    (bits ^ u32::from_be_bytes(*network)).leading_zeros() >= *prefix
  };
  !NOT_PUBLIC.iter().any(is_in)
}

fn is_public_ipv6(address: Ipv6Addr) -> bool {
  let bits = address.to_bits();
  // An IPv4 address, for networks that only have IPv6 (RFC 6052).
  if bits >> 32 == 0x0064_ff9b_0000_0000_0000_0000 {
    let [.., a, b, c, d] = address.octets();
    return is_public_ipv4(Ipv4Addr::new(a, b, c, d));
  }
  let is_in = |(network, prefix): &(u128, u32)| (bits ^ network).leading_zeros() >= *prefix;
  bits >> 125 == 1 && !NOT_PUBLIC_IPV6.iter().any(is_in)
}

#[cfg(test)]
mod tests {
  use super::*;

  fn public(address: &str) -> bool {
    is_public(address.parse().expect("an address"))
  }

  #[test]
  fn the_internet_is_public() {
    for address in [
      "1.1.1.1",
      "9.255.255.255",
      "11.0.0.0",
      "100.63.255.255",
      "100.128.0.0",
      "172.15.0.1",
      "172.32.0.1",
      "168.63.129.17",
      "198.17.255.255",
      "223.255.255.255",
      "2606:4700:4700::1111",
      "2001:200::1",
      "2003::1",
      "::ffff:1.1.1.1",
      "64:ff9b::101:101",
    ] {
      assert!(public(address), "{address}");
    }
  }

  #[test]
  fn everything_else_is_not() {
    for address in [
      "0.0.0.0",
      "0.1.2.3",
      "10.0.0.1",
      "100.64.0.1",
      "100.100.100.200",
      "127.0.0.1",
      "127.255.255.254",
      "169.254.169.254",
      "172.16.0.1",
      "172.31.255.255",
      "192.0.0.192",
      "192.168.1.1",
      "168.63.129.16",
      "198.19.0.1",
      "224.0.0.1",
      "240.0.0.1",
      "255.255.255.255",
      "::",
      "::1",
      "::7f00:1",
      "::ffff:127.0.0.1",
      "::ffff:169.254.169.254",
      "64:ff9b::a9fe:a9fe",
      "64:ff9b:1::1",
      "100::1",
      "2001::1",
      "2001:db8::1",
      "2002:7f00:1::",
      "3fff::1",
      "5f00::1",
      "fc00::1",
      "fd00:ec2::254",
      "fe80::1",
      "ff02::1",
    ] {
      assert!(!public(address), "{address}");
    }
  }
}
