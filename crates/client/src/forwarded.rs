use std::net::IpAddr;

use http::HeaderMap;
use limentin_config::Network;

/// A chain longer than this is not worth following.
const LONGEST_CHAIN: usize = 32;

/// The client of a request.
#[derive(Debug, Eq, PartialEq)]
pub struct Client {
  pub address: IpAddr,
  /// The proxies between the client and us, nearest to the client first, without the one that is
  /// connected to us.
  pub through: Vec<IpAddr>,
  /// Whether the other end of the connection may speak for others.
  pub trusted: bool,
}

#[must_use]
pub fn is_trusted(trusted: &[Network], address: IpAddr) -> bool {
  trusted.iter().any(|network| network.contains(address))
}

/// Reads `X-Forwarded-For` from the end, where each proxy adds the address it saw. The first one
/// that isn't a trusted proxy is the client: whatever stands before it is the client's own claim.
#[must_use]
pub fn resolve(peer: IpAddr, headers: &HeaderMap, trusted: &[Network]) -> Client {
  let peer = peer.to_canonical();
  let mut client = Client {
    address: peer,
    through: Vec::new(),
    trusted: is_trusted(trusted, peer),
  };
  if !client.trusted {
    return client;
  }
  let values: Vec<&str> = headers
    .get_all("x-forwarded-for")
    .iter()
    .map(|value| value.to_str().unwrap_or("?"))
    .collect();
  let chain = values.iter().flat_map(|value| value.split(',')).rev();
  let mut first = true;
  for text in chain.take(LONGEST_CHAIN) {
    // Something unreadable: the last address we are sure of has to do.
    let Some(address) = parse(text.trim()) else {
      break;
    };
    if !first {
      client.through.insert(0, client.address);
    }
    first = false;
    client.address = address;
    if !is_trusted(trusted, address) {
      break;
    }
  }
  client
}

/// Some proxies add a port.
fn parse(text: &str) -> Option<IpAddr> {
  let address = text
    .parse()
    .or_else(|_| text.parse().map(|socket: std::net::SocketAddr| socket.ip()))
    .ok()?;
  Some(IpAddr::to_canonical(&address))
}

#[cfg(test)]
mod tests {
  use http::HeaderValue;

  use super::*;

  fn client(peer: &str, forwarded: &[&'static str]) -> (String, Vec<String>) {
    let mut headers = HeaderMap::new();
    for value in forwarded {
      headers.append("x-forwarded-for", HeaderValue::from_static(value));
    }
    let trusted = [Network::parse("10.0.0.0/8").expect("a network")];
    let client = resolve(peer.parse().expect("an address"), &headers, &trusted);
    let through = client.through.iter().map(ToString::to_string).collect();
    (client.address.to_string(), through)
  }

  fn alone(address: &str) -> (String, Vec<String>) {
    (address.to_owned(), Vec::new())
  }

  #[test]
  fn a_stranger_can_not_choose_its_address() {
    assert_eq!(client("1.1.1.1", &["6.6.6.6"]), alone("1.1.1.1"));
  }

  #[test]
  fn a_trusted_proxy_names_the_client() {
    assert_eq!(client("10.0.0.1", &["1.1.1.1"]), alone("1.1.1.1"));
    assert_eq!(client("10.0.0.1", &["1.1.1.1:55"]), alone("1.1.1.1"));
    assert_eq!(client("::ffff:10.0.0.1", &["::1"]), alone("::1"));
  }

  #[test]
  fn what_the_client_wrote_itself_is_not_believed() {
    let through = |list: &[&str]| list.iter().map(ToString::to_string).collect();
    assert_eq!(
      client("10.0.0.1", &["6.6.6.6, 1.1.1.1, 10.0.0.2"]),
      ("1.1.1.1".to_owned(), through(&["10.0.0.2"]))
    );
    assert_eq!(
      client("10.0.0.1", &["6.6.6.6", "1.1.1.1"]),
      alone("1.1.1.1")
    );
  }

  #[test]
  fn stops_at_what_it_can_not_read() {
    assert_eq!(client("10.0.0.1", &["1.1.1.1, x"]), alone("10.0.0.1"));
    assert_eq!(
      client("10.0.0.1", &["1.1.1.1, unknown, 10.0.0.2"]),
      alone("10.0.0.2")
    );
    assert_eq!(client("10.0.0.1", &[]), alone("10.0.0.1"));
  }
}
