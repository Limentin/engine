//! Sockets that leave from an address that the config chose.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use limentin_config::Source;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpStream, UdpSocket};

/// Packets that arrive while nobody reads, in bytes.
const QUIC_BUFFER: usize = 1024 * 1024;

/// The address that a connection to `server` comes from. `None`: whatever the system chooses.
fn choose(
  source: &Source,
  server: SocketAddr,
  client: Option<SocketAddr>,
) -> io::Result<Option<IpAddr>> {
  let fits = |address: &IpAddr| address.is_ipv4() == server.is_ipv4();
  let wrong = |what: &str| {
    let kind = if server.is_ipv4() { "IPv4" } else { "IPv6" };
    Err(io::Error::other(format!("{what} has no {kind} address")))
  };
  match source {
    Source::System => Ok(None),
    Source::Own(addresses) => {
      let mut fitting: Vec<&IpAddr> = addresses.iter().filter(|one| fits(one)).collect();
      if fitting.is_empty() {
        return wrong("source");
      }
      Ok(Some(*fitting.swap_remove(fastrand::usize(..fitting.len()))))
    }
    Source::Client => match client.map(|client| client.ip().to_canonical()) {
      // Our own health checks speak for nobody.
      None => Ok(None),
      Some(client) if fits(&client) => Ok(Some(client)),
      Some(_) => wrong("the client"),
    },
  }
}

fn open(
  kind: Type,
  protocol: Protocol,
  server: SocketAddr,
  from: IpAddr,
  source: &Source,
) -> io::Result<Socket> {
  let socket = Socket::new(Domain::for_address(server), kind, Some(protocol))?;
  socket.set_nonblocking(true)?;
  if *source == Source::Client {
    let is_theirs = pretend(&socket, server.is_ipv4());
    is_theirs
      .map_err(|error| io::Error::new(error.kind(), format!("source = \"client\": {error}")))?;
  }
  choose_port_later(&socket);
  socket.bind(&SocketAddr::new(from, 0).into())?;
  Ok(socket)
}

/// Lets a socket use an address that isn't ours. It needs the right `CAP_NET_ADMIN`.
#[cfg(target_os = "linux")]
fn pretend(socket: &Socket, is_ipv4: bool) -> io::Result<()> {
  if is_ipv4 {
    socket.set_ip_transparent_v4(true)
  } else {
    socket.set_ip_transparent_v6(true)
  }
}

#[cfg(not(target_os = "linux"))]
fn pretend(_: &Socket, _: bool) -> io::Result<()> {
  Err(io::Error::other("only Linux can do it"))
}

/// The system picks the port once it knows the server. Otherwise all servers together would have to
/// share the ports of one address.
#[cfg(target_os = "linux")]
fn choose_port_later(socket: &Socket) {
  use nix::sys::socket::{setsockopt, sockopt::IpBindAddressNoPort};
  let _ = setsockopt(socket, IpBindAddressNoPort, &true);
}

#[cfg(not(target_os = "linux"))]
fn choose_port_later(_: &Socket) {}

pub async fn connect(
  source: &Source,
  server: SocketAddr,
  client: Option<SocketAddr>,
) -> io::Result<TcpStream> {
  let Some(from) = choose(source, server, client)? else {
    return TcpStream::connect(server).await;
  };
  let socket = open(Type::STREAM, Protocol::TCP, server, from, source)?;
  tokio::net::TcpSocket::from_std_stream(socket.into())
    .connect(server)
    .await
}

/// A socket that only speaks with `server`, so that the system tells us when nobody is there.
pub fn open_udp(
  source: &Source,
  server: SocketAddr,
  client: Option<SocketAddr>,
) -> io::Result<UdpSocket> {
  let socket = match choose(source, server, client)? {
    Some(from) => open(Type::DGRAM, Protocol::UDP, server, from, source)?,
    None => {
      let socket = Socket::new(
        Domain::for_address(server),
        Type::DGRAM,
        Some(Protocol::UDP),
      )?;
      socket.set_nonblocking(true)?;
      socket
    }
  };
  socket.connect(&server.into())?;
  UdpSocket::from_std(socket.into())
}

/// A socket for one QUIC connection, which finds out by itself when nobody is there.
///
/// # Errors
/// When the system has none left, or the config wants an address that isn't there.
pub fn open_quic(source: &Source, server: SocketAddr) -> io::Result<std::net::UdpSocket> {
  let from = choose(source, server, None)?.unwrap_or_else(|| match server {
    SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
    SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
  });
  let kind = Domain::for_address(server);
  let socket = Socket::new(kind, Type::DGRAM, Some(Protocol::UDP))?;
  socket.set_nonblocking(true)?;
  // The system may allow less.
  let _ = socket.set_recv_buffer_size(QUIC_BUFFER);
  let _ = socket.set_send_buffer_size(QUIC_BUFFER);
  socket.bind(&SocketAddr::new(from, 0).into())?;
  Ok(socket.into())
}

#[cfg(test)]
mod tests {
  use super::*;

  fn address(text: &str) -> SocketAddr {
    text.parse().expect("an address")
  }

  #[test]
  fn chooses_an_address_of_the_same_kind() {
    let own = Source::Own(vec![
      address("10.0.0.7:0").ip(),
      address("[2001:db8::7]:0").ip(),
    ]);
    let (four, six) = (address("10.0.0.1:1"), address("[2001:db8::1]:1"));
    let choose = |source: &Source, server, client| choose(source, server, client).ok();
    let ip = |text: &str| Some(Some(address(text).ip()));
    assert_eq!(choose(&own, four, None), ip("10.0.0.7:0"));
    assert_eq!(choose(&own, six, None), ip("[2001:db8::7]:0"));
    assert_eq!(choose(&Source::System, four, None), Some(None));
    let client = Some(address("[::ffff:1.2.3.4]:5"));
    assert_eq!(choose(&Source::Client, four, client), ip("1.2.3.4:0"));
    assert_eq!(choose(&Source::Client, six, client), None);
    assert_eq!(choose(&Source::Client, six, None), Some(None));
  }

  #[cfg(target_os = "linux")]
  #[tokio::test]
  async fn leaves_from_the_chosen_address() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await;
    let listener = listener.expect("a port");
    let server = listener.local_addr().expect("an address");
    // On Linux, everything that starts with 127 belongs to this computer.
    let source = Source::Own(vec![address("127.0.0.9:0").ip()]);
    let _stream = connect(&source, server, None).await.expect("a connection");
    let (_, peer) = listener.accept().await.expect("a client");
    assert_eq!(peer.ip(), address("127.0.0.9:0").ip());

    let listener = UdpSocket::bind("127.0.0.1:0").await.expect("a port");
    let server = listener.local_addr().expect("an address");
    let socket = open_udp(&source, server, None).expect("a socket");
    socket.send(b"a").await.expect("sent");
    let (_, peer) = listener.recv_from(&mut [0; 8]).await.expect("a datagram");
    assert_eq!(peer.ip(), address("127.0.0.9:0").ip());
  }
}
