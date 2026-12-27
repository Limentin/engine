use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::{Mutex, PoisonError};

/// As long as every system takes it, with the zero at its end.
const LONGEST: usize = 103;

/// The addresses that belong to one client: with IPv6, usually a whole /64.
#[must_use]
pub fn network_of(client: IpAddr) -> IpAddr {
  match client.to_canonical() {
    IpAddr::V4(client) => client.into(),
    IpAddr::V6(client) => Ipv6Addr::from_bits(client.to_bits() >> 64 << 64).into(),
  }
}

/// Where a server listens: an address of the network, or a Unix socket on this computer.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Place {
  Ip(SocketAddr),
  Unix(UnixSocket),
}

/// The path of a Unix socket. Small and quick to compare, because each path is kept only once.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct UnixSocket(&'static str);

/// They stay until the program ends. Only a config can add one.
static PATHS: Mutex<BTreeSet<&'static str>> = Mutex::new(BTreeSet::new());

impl Place {
  /// Nothing for a Unix socket.
  #[must_use]
  pub fn ip(self) -> Option<SocketAddr> {
    match self {
      Self::Ip(address) => Some(address),
      Self::Unix(_) => None,
    }
  }
}

impl UnixSocket {
  /// Nothing if no socket can have this path, or if it isn't a whole one.
  #[must_use]
  pub fn new(path: &str) -> Option<Self> {
    if !path.starts_with('/') || path.len() > LONGEST || path.contains(char::is_control) {
      return None;
    }
    let mut paths = PATHS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(known) = paths.get(path) {
      return Some(Self(known));
    }
    let path: &'static str = Box::leak(path.into());
    paths.insert(path);
    Some(Self(path))
  }

  #[must_use]
  pub fn path(self) -> &'static Path {
    Path::new(self.0)
  }
}

impl From<SocketAddr> for Place {
  fn from(address: SocketAddr) -> Self {
    Self::Ip(address)
  }
}

impl fmt::Display for Place {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Ip(address) => address.fmt(f),
      Self::Unix(socket) => socket.fmt(f),
    }
  }
}

impl fmt::Display for UnixSocket {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "unix:{}", self.0)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn the_same_path_is_the_same_place() {
    let one = UnixSocket::new("/run/php/fpm.sock").expect("a path");
    let other = UnixSocket::new(&format!("/run/php/{}.sock", "fpm")).expect("a path");
    assert_eq!(one, other);
    assert_ne!(Some(one), UnixSocket::new("/run/php/other.sock"));
    assert_eq!(Place::Unix(one).to_string(), "unix:/run/php/fpm.sock");
    assert_eq!(Place::Unix(one).ip(), None);
  }

  #[test]
  fn a_path_that_no_socket_can_have_is_refused() {
    let longest = format!("/{}", "x".repeat(LONGEST - 1));
    assert!(UnixSocket::new(&longest).is_some());
    for wrong in ["", "run/x", "/a\0b", "/a\nb", &format!("{longest}x")] {
      assert_eq!(UnixSocket::new(wrong), None, "{wrong:?}");
    }
  }
}
