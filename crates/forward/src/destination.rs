use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use limentin_request::decode;

/// What a name can have at most (RFC 1035).
const LONGEST_NAME: usize = 253;
const LONGEST_LABEL: usize = 63;
/// Where a request for a UDP tunnel says whom it is for (RFC 9298).
const UDP_PATH: &str = "/.well-known/masque/udp/";

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Host {
  /// Lowercase, without a dot at the end.
  Name(String),
  Address(IpAddr),
}

/// Where a client wants to go.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Destination {
  pub host: Host,
  pub port: u16,
}

impl fmt::Display for Host {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Name(name) => f.write_str(name),
      Self::Address(address) => address.fmt(f),
    }
  }
}

impl fmt::Display for Destination {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match &self.host {
      Host::Address(IpAddr::V6(address)) => write!(f, "[{address}]:{}", self.port),
      host => write!(f, "{host}:{}", self.port),
    }
  }
}

impl Destination {
  /// `None` for what could be read in two ways. `0x7f.1`, `127.1` and `2130706433` are such: they
  /// look like names, and many programs take them for `127.0.0.1`.
  #[must_use]
  pub fn read(host: &str, port: u16) -> Option<Self> {
    if port == 0 {
      return None;
    }
    let inner = host
      .strip_prefix('[')
      .and_then(|rest| rest.strip_suffix(']'));
    let host = if let Some(inner) = inner {
      Host::Address(inner.parse::<Ipv6Addr>().ok()?.into())
    } else if let Ok(address) = host.parse::<IpAddr>() {
      Host::Address(address)
    } else {
      Host::Name(read_name(host)?)
    };
    let host = match host {
      Host::Address(address) => Host::Address(address.to_canonical()),
      name @ Host::Name(_) => name,
    };
    Some(Self { host, port })
  }

  /// `example.com:443`, as `CONNECT` has it. The port has to be there.
  #[must_use]
  pub fn read_authority(text: &str) -> Option<Self> {
    let (host, port) = text.rsplit_once(':')?;
    if host.contains(':') && !host.starts_with('[') {
      return None;
    }
    Self::read(host, read_port(port)?)
  }
}

fn read_port(text: &str) -> Option<u16> {
  let is_number = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
  text.parse().ok().filter(|_| is_number)
}

fn read_name(text: &str) -> Option<String> {
  let name = text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase();
  let is_label = |label: &str| {
    (1..=LONGEST_LABEL).contains(&label.len())
      && label
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
  };
  let last = name.rsplit('.').next()?;
  let is_number = last.bytes().all(|byte| byte.is_ascii_digit())
    || last
      .strip_prefix("0x")
      .is_some_and(|rest| rest.bytes().all(|byte| byte.is_ascii_hexdigit()));
  let is_good = name.len() <= LONGEST_NAME && name.split('.').all(is_label) && !is_number;
  is_good.then_some(name)
}

/// Whom a UDP tunnel is for: `/.well-known/masque/udp/<host>/<port>/`. The colons of an IPv6
/// address are written as `%3A` there.
#[must_use]
pub fn read_udp_path(path: &str) -> Option<Destination> {
  let rest = path.strip_prefix(UDP_PATH)?;
  let (host, port) = rest.strip_suffix('/').unwrap_or(rest).split_once('/')?;
  let host = decode(host);
  // The brackets belong to addresses, and here is only a part of one.
  if host.contains('[') {
    return None;
  }
  Destination::read(&host, read_port(port)?)
}

impl From<(Ipv4Addr, u16)> for Destination {
  fn from((address, port): (Ipv4Addr, u16)) -> Self {
    Self {
      host: Host::Address(address.into()),
      port,
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn read(text: &str) -> Option<String> {
    Destination::read_authority(text).map(|one| one.to_string())
  }

  #[test]
  fn reads_names_and_addresses() {
    for (text, wanted) in [
      ("Example.COM.:443", "example.com:443"),
      ("a_b.example:80", "a_b.example:80"),
      ("192.0.2.1:80", "192.0.2.1:80"),
      ("[2001:DB8::1]:443", "[2001:db8::1]:443"),
      ("[::ffff:127.0.0.1]:443", "127.0.0.1:443"),
      ("localhost:1", "localhost:1"),
      ("1.example:1", "1.example:1"),
    ] {
      assert_eq!(read(text).as_deref(), Some(wanted), "{text}");
    }
  }

  #[test]
  fn refuses_what_others_could_read_differently() {
    let long = format!("{}:1", "a".repeat(64));
    for text in [
      "",
      ":443",
      "example.com",
      "example.com:",
      "example.com:0",
      "example.com:+80",
      "example.com:65536",
      "example.com:80:80",
      "::1:443",
      "[::1:443",
      "[127.0.0.1]:443",
      "[fe80::1%eth0]:443",
      "me@example.com:443",
      "exa mple.com:443",
      "example.com/x:443",
      "a..b:443",
      ".a:443",
      "a..:443",
      "127.1:443",
      "2130706433:443",
      "0x7f.0x1:443",
      "0x7f000001:443",
      "0x:443",
      "0177.0.0.1:443",
      "1.2.3.4.5:443",
      "\u{ff11}27.0.0.1:443",
      long.as_str(),
    ] {
      assert_eq!(read(text), None, "{text:?}");
    }
  }

  #[test]
  fn reads_whom_a_udp_tunnel_is_for() {
    let read = |path: &str| read_udp_path(path).map(|one| one.to_string());
    let path = "/.well-known/masque/udp/2001%3Adb8%3A%3A42/443/";
    assert_eq!(read(path).as_deref(), Some("[2001:db8::42]:443"));
    let path = "/.well-known/masque/udp/example.com/443";
    assert_eq!(read(path).as_deref(), Some("example.com:443"));
    for path in [
      "/.well-known/masque/udp/example.com",
      "/.well-known/masque/udp//443/",
      "/.well-known/masque/udp/a/443/x",
      "/.well-known/masque/udp/a%2Fb/443/",
      "/.well-known/masque/udp/%5B::1%5D/443/",
      "/udp/a/443/",
    ] {
      assert_eq!(read(path), None, "{path}");
    }
  }
}
