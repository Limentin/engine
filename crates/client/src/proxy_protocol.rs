//! The PROXY protocol, versions 1 and 2: a few bytes before everything else on a connection, in
//! which a proxy says who its client is.
//! <https://www.haproxy.org/download/3.0/doc/proxy-protocol.txt>

use std::fmt;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use limentin_config::{Protocol, ProxyProtocol};
use tokio::io::{AsyncRead, AsyncReadExt};

const SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
/// The specification says that every header of version 1 fits in here.
const LONGEST_V1: usize = 107;
/// Far more than addresses and the usual extras need.
const LONGEST_V2: usize = 4096;

/// Whom a proxy speaks for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Named {
  pub client: SocketAddr,
  /// The private connection of a cloud through which the client came: an endpoint of AWS such as
  /// `vpce-08d2bf15fac5001c9`, or the number that Azure or Google gave it.
  pub private_link: Option<String>,
}

impl From<SocketAddr> for Named {
  fn from(client: SocketAddr) -> Self {
    Self {
      client,
      private_link: None,
    }
  }
}

#[derive(Debug)]
pub enum HeaderError {
  Read(io::Error),
  /// The connection doesn't start with a valid header.
  Invalid,
}

impl fmt::Display for HeaderError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Read(error) => write!(f, "{error}"),
      Self::Invalid => f.write_str("no valid PROXY protocol header"),
    }
  }
}

impl std::error::Error for HeaderError {}

impl From<io::Error> for HeaderError {
  fn from(error: io::Error) -> Self {
    Self::Read(error)
  }
}

/// Reads the header and nothing after it. `None` when the proxy speaks for itself, such as for its
/// own health checks.
///
/// # Errors
/// When the connection breaks or starts with something else.
pub async fn read_header<S: AsyncRead + Unpin>(
  stream: &mut S,
) -> Result<Option<Named>, HeaderError> {
  let mut start = [0; 12];
  stream.read_exact(&mut start).await?;
  if &start == SIGNATURE {
    let mut rest = [0; 4];
    stream.read_exact(&mut rest).await?;
    let [version, family, high, low] = rest;
    let length = usize::from(u16::from_be_bytes([high, low]));
    if length > LONGEST_V2 {
      return Err(HeaderError::Invalid);
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await?;
    return read_v2(version, family, &body);
  }
  // No version 1 header is as short as what we have, and its end must not be passed.
  let mut line = start.to_vec();
  while !line.ends_with(b"\r\n") {
    if line.len() >= LONGEST_V1 || !line.starts_with(b"PROXY ") {
      return Err(HeaderError::Invalid);
    }
    line.push(stream.read_u8().await?);
  }
  read_v1(&line)
}

fn read_v1(line: &[u8]) -> Result<Option<Named>, HeaderError> {
  let line = std::str::from_utf8(line).map_err(|_| HeaderError::Invalid)?;
  let line = line.strip_suffix("\r\n").ok_or(HeaderError::Invalid)?;
  let mut words = line.split(' ');
  if words.next() != Some("PROXY") {
    return Err(HeaderError::Invalid);
  }
  let family = words.next().ok_or(HeaderError::Invalid)?;
  if family == "UNKNOWN" {
    return Ok(None);
  }
  let (Some(source), Some(target), Some(port), Some(target_port), None) = (
    words.next(),
    words.next(),
    words.next(),
    words.next(),
    words.next(),
  ) else {
    return Err(HeaderError::Invalid);
  };
  let port: u16 = port.parse().map_err(|_| HeaderError::Invalid)?;
  let _: u16 = target_port.parse().map_err(|_| HeaderError::Invalid)?;
  let source = match family {
    "TCP4" => source
      .parse::<Ipv4Addr>()
      .and_then(|source| target.parse::<Ipv4Addr>().map(|_| source.into())),
    "TCP6" => source
      .parse::<Ipv6Addr>()
      .and_then(|source| target.parse::<Ipv6Addr>().map(|_| source.into())),
    _ => return Err(HeaderError::Invalid),
  };
  source
    .map(|source| Some(SocketAddr::new(source, port).into()))
    .map_err(|_| HeaderError::Invalid)
}

fn read_v2(version: u8, family: u8, body: &[u8]) -> Result<Option<Named>, HeaderError> {
  match version {
    0x20 => return Ok(None),
    0x21 => {}
    _ => return Err(HeaderError::Invalid),
  }
  match family {
    // TCP over IPv4: two addresses, two ports.
    0x11 => {
      let (source, rest) = body.split_first_chunk::<4>().ok_or(HeaderError::Invalid)?;
      let (port, more) = port_after::<4>(rest)?;
      let client = (*source, port).into();
      let private_link = private_link(more);
      Ok(Some(Named {
        client,
        private_link,
      }))
    }
    0x21 => {
      let (source, rest) = body.split_first_chunk::<16>().ok_or(HeaderError::Invalid)?;
      let (port, more) = port_after::<16>(rest)?;
      let client = (*source, port).into();
      let private_link = private_link(more);
      Ok(Some(Named {
        client,
        private_link,
      }))
    }
    // Not said, or a Unix socket.
    0x00 | 0x31 => Ok(None),
    _ => Err(HeaderError::Invalid),
  }
}

/// Looks through what follows the addresses: a kind, a length and that many bytes, again and again.
/// Every cloud has a kind of its own.
fn private_link(mut rest: &[u8]) -> Option<String> {
  while let Some(([kind, high, low], after)) = rest.split_first_chunk::<3>() {
    let length = usize::from(u16::from_be_bytes([*high, *low]));
    let (value, after) = after.split_at_checked(length)?;
    rest = after;
    match (kind, value) {
      (0xEA, [1, name @ ..]) => {
        let is_name = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'-';
        let name = std::str::from_utf8(name).ok()?;
        return name.as_bytes().iter().all(is_name).then(|| name.to_owned());
      }
      (0xEE, [1, id @ ..]) => {
        return id
          .try_into()
          .ok()
          .map(|id| u32::from_le_bytes(id).to_string());
      }
      (0xE0, id) => {
        return id
          .try_into()
          .ok()
          .map(|id| u64::from_be_bytes(id).to_string());
      }
      _ => {}
    }
  }
  None
}

/// The first port after the second address, if both ports are there, and what follows them.
fn port_after<const ADDRESS: usize>(rest: &[u8]) -> Result<(u16, &[u8]), HeaderError> {
  let (_, ports) = rest
    .split_first_chunk::<ADDRESS>()
    .ok_or(HeaderError::Invalid)?;
  let (ports, rest) = ports.split_first_chunk::<4>().ok_or(HeaderError::Invalid)?;
  let [high, low, ..] = *ports;
  Ok((u16::from_be_bytes([high, low]), rest))
}

/// The header to send to a backend.
#[must_use]
pub fn write_header(version: ProxyProtocol, client: SocketAddr, server: SocketAddr) -> Vec<u8> {
  write(version, Protocol::Tcp, client, server)
}

/// The same for UDP, where it stands in front of the first datagram. Only version 2 has it.
#[must_use]
pub fn write_udp_header(client: SocketAddr, server: SocketAddr) -> Vec<u8> {
  write(ProxyProtocol::V2, Protocol::Udp, client, server)
}

fn write(
  version: ProxyProtocol,
  protocol: Protocol,
  client: SocketAddr,
  server: SocketAddr,
) -> Vec<u8> {
  let kind = match protocol {
    Protocol::Tcp => 1,
    Protocol::Udp => 2,
  };
  // Both ends in the same family: IPv4 becomes IPv6 if the other one is.
  let client = SocketAddr::new(client.ip().to_canonical(), client.port());
  let server = SocketAddr::new(server.ip().to_canonical(), server.port());
  match (client, server) {
    (SocketAddr::V4(client), SocketAddr::V4(server)) => match version {
      ProxyProtocol::V1 => format!(
        "PROXY TCP4 {} {} {} {}\r\n",
        client.ip(),
        server.ip(),
        client.port(),
        server.port()
      )
      .into_bytes(),
      ProxyProtocol::V2 => v2(
        0x10 | kind,
        &client.ip().octets(),
        &server.ip().octets(),
        client.port(),
        server.port(),
      ),
    },
    _ => {
      let v6 = |address: SocketAddr| match address {
        SocketAddr::V4(address) => address.ip().to_ipv6_mapped(),
        SocketAddr::V6(address) => *address.ip(),
      };
      let (from, to) = (v6(client), v6(server));
      match version {
        ProxyProtocol::V1 => format!(
          "PROXY TCP6 {from} {to} {} {}\r\n",
          client.port(),
          server.port()
        )
        .into_bytes(),
        ProxyProtocol::V2 => v2(
          0x20 | kind,
          &from.octets(),
          &to.octets(),
          client.port(),
          server.port(),
        ),
      }
    }
  }
}

fn v2(family: u8, client: &[u8], server: &[u8], from: u16, to: u16) -> Vec<u8> {
  let length = u16::try_from(client.len() + server.len() + 4).unwrap_or(0);
  let mut header = SIGNATURE.to_vec();
  header.extend_from_slice(&[0x21, family]);
  header.extend_from_slice(&length.to_be_bytes());
  header.extend_from_slice(client);
  header.extend_from_slice(server);
  header.extend_from_slice(&from.to_be_bytes());
  header.extend_from_slice(&to.to_be_bytes());
  header
}

#[cfg(test)]
mod tests {
  use super::*;

  /// The client in the header, and what is left for the next reader.
  async fn read(bytes: &[u8]) -> Result<(Option<SocketAddr>, Vec<u8>), HeaderError> {
    let mut stream = bytes;
    let named = read_header(&mut stream).await?;
    Ok((named.map(|named| named.client), stream.to_vec()))
  }

  #[tokio::test]
  async fn knows_the_private_links_of_the_clouds() {
    let address: SocketAddr = "1.2.3.4:5".parse().expect("an address");
    for (more, wanted) in [
      (
        b"\x04\x00\x01x\xEA\x00\x09\x01vpce-08d".as_slice(),
        Some("vpce-08d"),
      ),
      (b"\xEE\x00\x05\x01\x01\x00\x00\x01", Some("16777217")),
      (b"\xE0\x00\x08\0\0\0\0\0\0\x01\0", Some("256")),
      (b"\xEA\x00\x05\x01a\nbc", None),
      (b"\xEA\xff\xff\x01", None),
      (b"\xEA", None),
      (b"", None),
    ] {
      let mut bytes = write_header(ProxyProtocol::V2, address, address);
      let length = u16::try_from(12 + more.len()).expect("short");
      bytes.splice(14..16, length.to_be_bytes());
      bytes.extend_from_slice(more);
      let named = read_header(&mut bytes.as_slice()).await.expect("a header");
      let named = named.expect("a client");
      assert_eq!(named.client, address);
      assert_eq!(named.private_link.as_deref(), wanted, "{more:?}");
    }
  }

  #[tokio::test]
  async fn reads_back_what_it_writes_and_nothing_more() {
    for (client, server) in [("1.2.3.4:5", "6.7.8.9:80"), ("[2001:db8::1]:5", "[::1]:80")] {
      for version in [ProxyProtocol::V1, ProxyProtocol::V2] {
        let client: SocketAddr = client.parse().expect("an address");
        let mut bytes = write_header(version, client, server.parse().expect("an address"));
        bytes.extend_from_slice(b"GET /");
        let (read, rest) = read(&bytes).await.expect("a header");
        assert_eq!(read, Some(client));
        assert_eq!(rest, b"GET /");
      }
    }
  }

  #[tokio::test]
  async fn a_mixed_pair_is_written_as_ipv6() {
    let bytes = write_header(
      ProxyProtocol::V1,
      "1.2.3.4:5".parse().expect("an address"),
      "[::1]:80".parse().expect("an address"),
    );
    assert_eq!(bytes, b"PROXY TCP6 ::ffff:1.2.3.4 ::1 5 80\r\n");
  }

  #[tokio::test]
  async fn a_proxy_may_speak_for_itself() {
    let (client, _) = read(b"PROXY UNKNOWN\r\n").await.expect("a header");
    assert_eq!(client, None);
    let mut local = SIGNATURE.to_vec();
    local.extend_from_slice(&[0x20, 0, 0, 0]);
    let (client, _) = read(&local).await.expect("a header");
    assert_eq!(client, None);
  }

  #[tokio::test]
  async fn refuses_everything_else() {
    let mut huge = SIGNATURE.to_vec();
    huge.extend_from_slice(&[0x21, 0x11, 0xff, 0xff]);
    let mut short = SIGNATURE.to_vec();
    short.extend_from_slice(&[0x21, 0x11, 0, 4, 1, 2, 3, 4]);
    let mut version = SIGNATURE.to_vec();
    version.extend_from_slice(&[0x31, 0x11, 0, 0]);
    let endless = [b"PROXY TCP4 ".as_slice(), &[b'1'; 200]].concat();
    for bytes in [
      b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".as_slice(),
      b"PROXY TCP4 1.2.3.4 1.2.3.4 1 99999\r\n",
      b"PROXY TCP4 ::1 ::1 1 1\r\n",
      b"PROXY TCP4 1.2.3.4 1.2.3.4 1\r\n",
      b"PROXY TCP4  1.2.3.4 1.2.3.4 1 1\r\n",
      b"PROXY UDP4 1.2.3.4 1.2.3.4 1 1\r\n",
      &endless,
      &huge,
      &short,
      &version,
    ] {
      assert!(
        matches!(read(bytes).await, Err(HeaderError::Invalid)),
        "{bytes:?}"
      );
    }
  }

  #[tokio::test]
  async fn a_header_cut_anywhere_is_an_error() {
    let address = "1.2.3.4:5".parse().expect("an address");
    for version in [ProxyProtocol::V1, ProxyProtocol::V2] {
      let bytes = write_header(version, address, address);
      for end in 0..bytes.len() {
        let cut = bytes.get(..end).expect("a piece");
        assert!(read(cut).await.is_err(), "{end}");
      }
    }
  }

  /// Every header that differs in one byte from a good one.
  #[tokio::test]
  async fn one_changed_byte_never_confuses_the_reader() {
    for (version, address) in [
      (ProxyProtocol::V1, "1.2.3.4:5"),
      (ProxyProtocol::V1, "[2001:db8::1]:5"),
      (ProxyProtocol::V2, "1.2.3.4:5"),
      (ProxyProtocol::V2, "[2001:db8::1]:5"),
    ] {
      let address: SocketAddr = address.parse().expect("an address");
      let good = write_header(version, address, address);
      for at in 0..good.len() {
        for byte in 0..=u8::MAX {
          let mut bytes = good.clone();
          *bytes.get_mut(at).expect("a byte") = byte;
          bytes.extend_from_slice(b"GET /");
          let Ok((Some(client), rest)) = read(&bytes).await else {
            continue;
          };
          assert!(b"GET /".ends_with(&rest), "{bytes:?}");
          let again = write_header(version, client, client);
          assert_eq!(read(&again).await.expect("a header").0, Some(client));
        }
      }
    }
  }

  #[test]
  fn udp_only_has_another_kind() {
    for address in ["1.2.3.4:5", "[2001:db8::1]:5"] {
      let address: SocketAddr = address.parse().expect("an address");
      let tcp = write_header(ProxyProtocol::V2, address, address);
      let udp = write_udp_header(address, address);
      assert_eq!(udp[13], tcp[13] + 1);
      assert!(udp[..13] == tcp[..13] && udp[14..] == tcp[14..]);
    }
  }
}
