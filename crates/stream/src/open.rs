//! Opens the addresses of the config, with the options of their sockets.

use std::io;
use std::net::SocketAddr;

use limentin_config::{Http3, Listener, UdpListener};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};

/// Ports to try, when one has to be free for TCP and UDP.
const TRIES: usize = 20;
/// What the system keeps for us while we are busy, in bytes. Many clients send at the same moment,
/// and a datagram without room is lost.
const UDP_BUFFER: usize = 2 * 1024 * 1024;

/// `may_be_elsewhere` says that another gateway may have the address now, and this one later.
///
/// # Errors
/// When the system doesn't let us have it, with the address in the text.
pub fn open_tcp(options: &Listener, may_be_elsewhere: bool) -> io::Result<TcpListener> {
  let mut listener = open_tcp_once(options, may_be_elsewhere)?;
  if options.address.port() == 0 && options.http3 != Http3::Off {
    // The system chooses the port, and HTTP/3 needs the same one for UDP. Somebody may have that.
    for _ in 0..TRIES {
      let twin = SocketAddr::new(options.address.ip(), listener.local_addr()?.port());
      if std::net::UdpSocket::bind(twin).is_ok() {
        break;
      }
      listener = open_tcp_once(options, may_be_elsewhere)?;
    }
  }
  Ok(listener)
}

fn open_tcp_once(options: &Listener, may_be_elsewhere: bool) -> io::Result<TcpListener> {
  let address = options.address;
  let open = || {
    let socket = socket(
      address,
      Type::STREAM,
      options.interface.as_deref(),
      may_be_elsewhere,
    )?;
    // Or a restart would have to wait for the last connections to be forgotten.
    socket.set_reuse_address(true)?;
    set_buffers(&socket, options.receive_buffer, options.send_buffer)?;
    socket.set_keepalive(options.keepalive)?;
    if options.any_address {
      take_any_address(&socket, address)?;
    }
    socket.bind(&address.into())?;
    socket.listen(i32::try_from(options.backlog).unwrap_or(i32::MAX))?;
    TcpListener::from_std(socket.into())
  };
  open().map_err(|error| at(address, "", &error))
}

/// # Errors
/// When the system doesn't let us have it, with the address in the text.
pub fn open_udp(options: &UdpListener, may_be_elsewhere: bool) -> io::Result<crate::Socket> {
  let address = options.address;
  let open = || {
    let socket = socket(
      address,
      Type::DGRAM,
      options.interface.as_deref(),
      may_be_elsewhere,
    )?;
    // Some systems don't allow so much, and then their usual size has to do.
    let _ = socket.set_recv_buffer_size(UDP_BUFFER);
    let _ = socket.set_send_buffer_size(UDP_BUFFER);
    set_buffers(&socket, options.receive_buffer, options.send_buffer)?;
    socket.bind(&address.into())?;
    crate::Socket::new(UdpSocket::from_std(socket.into())?)
  };
  open().map_err(|error| at(address, " (UDP)", &error))
}

/// For HTTP/3 on the address of a TCP listener. `port` is the one that TCP has. Where the system can
/// share the clients of an address out between several sockets, there are up to `most`, so that each
/// thread has its own.
///
/// # Errors
/// When the system doesn't let us have it, with the address in the text.
pub fn open_quic(
  options: &Listener,
  port: u16,
  may_be_elsewhere: bool,
  most: usize,
) -> io::Result<Vec<std::net::UdpSocket>> {
  let address = SocketAddr::new(options.address.ip(), port);
  let open = |address: SocketAddr, is_shared: bool| {
    let socket = socket(
      address,
      Type::DGRAM,
      options.interface.as_deref(),
      may_be_elsewhere,
    )?;
    // Some systems don't allow so much, and then their usual size has to do.
    let _ = socket.set_recv_buffer_size(UDP_BUFFER);
    let _ = socket.set_send_buffer_size(UDP_BUFFER);
    if is_shared {
      share(&socket)?;
    }
    socket.bind(&address.into())?;
    Ok(socket)
  };
  // The first one has to be alone at first. Otherwise a second gateway could open the address too.
  let first = open(address, false).map_err(|error| at(address, " (UDP, for HTTP/3)", &error))?;
  let mut all = Vec::new();
  if most > 1 && share(&first).is_ok() {
    let address = first.local_addr()?.as_socket().unwrap_or(address);
    // Fewer do as well.
    all.extend((1..most).map_while(|_| open(address, true).ok()));
  }
  all.insert(0, first);
  Ok(all.into_iter().map(Into::into).collect())
}

/// Lets other sockets of this user have the same address. Only Linux shares the clients out then.
#[cfg(target_os = "linux")]
fn share(socket: &Socket) -> io::Result<()> {
  socket.set_reuse_port(true)
}

#[cfg(not(target_os = "linux"))]
fn share(_: &Socket) -> io::Result<()> {
  Err(io::ErrorKind::Unsupported.into())
}

fn at(address: SocketAddr, what: &str, error: &io::Error) -> io::Error {
  io::Error::new(error.kind(), format!("{address}{what}: {error}"))
}

fn socket(
  address: SocketAddr,
  kind: Type,
  interface: Option<&str>,
  may_be_elsewhere: bool,
) -> io::Result<Socket> {
  let protocol = if kind == Type::DGRAM {
    Protocol::UDP
  } else {
    Protocol::TCP
  };
  let socket = Socket::new(Domain::for_address(address), kind, Some(protocol))?;
  socket.set_nonblocking(true)?;
  if address.is_ipv6() {
    // Otherwise `[::]:80` would also take IPv4, and nobody else could have `0.0.0.0:80`.
    socket.set_only_v6(true)?;
  }
  if may_be_elsewhere {
    do_without(&socket, address)?;
  }
  if let Some(interface) = interface {
    keep_to(&socket, interface)
      .map_err(|error| io::Error::new(error.kind(), format!("interface {interface}: {error}")))?;
  }
  Ok(socket)
}

fn set_buffers(socket: &Socket, receive: Option<u32>, send: Option<u32>) -> io::Result<()> {
  let size = |size: u32| usize::try_from(size).unwrap_or(usize::MAX);
  if let Some(receive) = receive {
    socket.set_recv_buffer_size(size(receive))?;
  }
  if let Some(send) = send {
    socket.set_send_buffer_size(size(send))?;
  }
  Ok(())
}

/// Opens it although it isn't here yet.
#[cfg(target_os = "linux")]
fn do_without(socket: &Socket, address: SocketAddr) -> io::Result<()> {
  if address.is_ipv4() {
    socket.set_freebind_v4(true)
  } else {
    socket.set_freebind_v6(true)
  }
}

/// Then it has to be here.
#[cfg(not(target_os = "linux"))]
fn do_without(_: &Socket, _: SocketAddr) -> io::Result<()> {
  Ok(())
}

/// Also connections to addresses that aren't ours.
#[cfg(target_os = "linux")]
fn take_any_address(socket: &Socket, address: SocketAddr) -> io::Result<()> {
  let taken = if address.is_ipv4() {
    socket.set_ip_transparent_v4(true)
  } else {
    socket.set_ip_transparent_v6(true)
  };
  let needs = |error: io::Error| {
    let text = format!("tproxy needs the right CAP_NET_ADMIN: {error}");
    io::Error::new(error.kind(), text)
  };
  taken.map_err(needs)
}

#[cfg(not(target_os = "linux"))]
fn take_any_address(_: &Socket, _: SocketAddr) -> io::Result<()> {
  Err(io::Error::other("only Linux can do it"))
}

#[cfg(target_os = "linux")]
fn keep_to(socket: &Socket, interface: &str) -> io::Result<()> {
  socket.bind_device(Some(interface.as_bytes()))
}

#[cfg(not(target_os = "linux"))]
fn keep_to(_: &Socket, _: &str) -> io::Result<()> {
  Err(io::Error::other("only Linux can do it"))
}
