//! Who may open a connection.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};

/// With so many open handshakes, every new client has to show its address first. An attacker who
/// invents addresses doesn't get further than that.
const MANY_HANDSHAKES: usize = 100;

/// How many connections each client has.
#[derive(Default)]
pub struct Clients(Mutex<HashMap<IpAddr, usize>>);

/// One connection of a client. Dropping it ends it.
pub struct Counted {
  clients: Arc<Clients>,
  client: IpAddr,
}

impl Clients {
  #[must_use]
  pub fn number(&self, client: IpAddr) -> usize {
    let clients = self.0.lock().unwrap_or_else(PoisonError::into_inner);
    clients.get(&network(client)).copied().unwrap_or(0)
  }

  /// Counts one more, until what it returns is dropped.
  #[must_use]
  pub fn enter(self: &Arc<Self>, client: IpAddr) -> Counted {
    let client = network(client);
    let mut clients = self.0.lock().unwrap_or_else(PoisonError::into_inner);
    *clients.entry(client).or_default() += 1;
    Counted {
      clients: Arc::clone(self),
      client,
    }
  }
}

impl Drop for Counted {
  fn drop(&mut self) {
    let mut clients = self
      .clients
      .0
      .lock()
      .unwrap_or_else(PoisonError::into_inner);
    if let Some(number) = clients.get_mut(&self.client) {
      *number -= 1;
      if *number == 0 {
        clients.remove(&self.client);
      }
    }
  }
}

/// With IPv6, one client usually has a whole /64.
fn network(client: IpAddr) -> IpAddr {
  match client.to_canonical() {
    IpAddr::V4(client) => client.into(),
    IpAddr::V6(client) => Ipv6Addr::from_bits(client.to_bits() >> 64 << 64).into(),
  }
}

/// What a client that wants a connection gets.
#[derive(Debug, Eq, PartialEq)]
pub enum Verdict {
  Welcome,
  /// It has to show that its address is its own.
  CheckAddress,
  Refuse,
}

/// A stranger can write any address on a packet, so an address that isn't checked yet neither gets
/// much work out of us nor has its limit held against it.
#[must_use]
pub fn judge(
  is_checked: bool,
  always_check: bool,
  handshakes: usize,
  has_too_many: bool,
) -> Verdict {
  if !is_checked && (always_check || handshakes >= MANY_HANDSHAKES || has_too_many) {
    return Verdict::CheckAddress;
  }
  if has_too_many {
    Verdict::Refuse
  } else {
    Verdict::Welcome
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn an_unchecked_address_never_gets_much() {
    assert_eq!(judge(false, false, 0, false), Verdict::Welcome);
    assert_eq!(judge(false, true, 0, false), Verdict::CheckAddress);
    let many = MANY_HANDSHAKES;
    assert_eq!(judge(false, false, many, false), Verdict::CheckAddress);
    // Somebody else may be using its address.
    assert_eq!(judge(false, false, 0, true), Verdict::CheckAddress);
    assert_eq!(judge(true, true, many, false), Verdict::Welcome);
    assert_eq!(judge(true, false, 0, true), Verdict::Refuse);
  }

  #[test]
  fn clients_count_by_network() {
    let clients = Arc::new(Clients::default());
    let ip = |text: &str| text.parse::<IpAddr>().expect("an address");
    let one = clients.enter(ip("2001:db8::1"));
    let other = clients.enter(ip("2001:db8::ffff:1"));
    assert_eq!(clients.number(ip("2001:db8::2")), 2);
    assert_eq!(clients.number(ip("2001:db8:0:1::1")), 0);
    let _v4 = clients.enter(ip("10.0.0.1"));
    assert_eq!(clients.number(ip("::ffff:10.0.0.1")), 1);
    assert_eq!(clients.number(ip("10.0.0.2")), 0);
    drop((one, other));
    let left = clients.0.lock().expect("a lock").len();
    assert_eq!(left, 1);
  }
}
