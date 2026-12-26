//! UDP sockets that take and send many datagrams with one call to the system, where the system can.

use std::cell::Cell;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsFd, BorrowedFd};

use bytes::{Bytes, BytesMut};
use quinn_udp::{EcnCodepoint, RecvMeta, Transmit, UdpSockRef, UdpSocketState};
use tokio::io::Interest;
use tokio::net::UdpSocket;

/// The largest datagram, or many of the same client that the system put together.
const LARGEST: usize = 65_535;
/// Longer ones can't be sent together: they don't fit in one packet of the usual network.
const LONGEST_TOGETHER: usize = 1472;
/// What the system takes with one call, with room for the headers.
const MOST_TOGETHER: usize = 65_000;

pub struct Socket {
  socket: UdpSocket,
  state: UdpSocketState,
  /// The other side, if there is only one.
  peer: Option<SocketAddr>,
}

/// Memory for what one call can receive.
pub struct Room {
  memory: Box<[u8]>,
  about: Vec<RecvMeta>,
  filled: usize,
}

/// One or more datagrams that came the same way. All but the last have the same length.
#[derive(Clone, Copy, Debug)]
struct Batch<'a> {
  /// Who sent them.
  from: SocketAddr,
  /// The address of ours that they were sent to, if the system says so.
  to: Option<IpAddr>,
  bytes: &'a [u8],
  /// The length of each.
  length: usize,
  /// How full the network is on the way.
  congestion: Option<EcnCodepoint>,
}

/// The same, to keep.
#[derive(Clone, Debug)]
pub struct Datagram {
  pub bytes: Bytes,
  pub length: usize,
  congestion: Option<EcnCodepoint>,
}

impl Room {
  /// For `count` clients at once.
  #[must_use]
  pub fn new(count: usize) -> Self {
    let count = count.clamp(1, quinn_udp::BATCH_SIZE);
    Self {
      memory: vec![0; count * LARGEST].into_boxed_slice(),
      about: vec![RecvMeta::default(); count],
      filled: 0,
    }
  }

  fn batches(&self) -> impl Iterator<Item = Batch<'_>> {
    let filled = self.memory.chunks(LARGEST).zip(&self.about);
    filled.take(self.filled).filter_map(|(memory, about)| {
      Some(Batch {
        from: about.addr,
        to: about.dst_ip,
        bytes: memory.get(..about.len)?,
        length: about.stride.max(1),
        congestion: about.ecn,
      })
    })
  }

  /// The same, but what came one after the other from the same client is one batch. Sending that is
  /// one call to the system instead of many.
  pub fn gathered(&self) -> impl Iterator<Item = Gathered> {
    let mut batches = self.batches().peekable();
    std::iter::from_fn(move || {
      let first = batches.next()?;
      let mut bytes = BytesMut::from(first.bytes);
      while let Some(next) = batches.next_if(|next| first.may_go_on(bytes.len(), next)) {
        bytes.extend_from_slice(next.bytes);
      }
      Some(Gathered {
        from: first.from,
        to: first.to,
        datagrams: Datagram {
          bytes: bytes.freeze(),
          length: first.length,
          congestion: first.congestion,
        },
      })
    })
  }
}

/// Datagrams that came the same way, to keep.
#[derive(Clone, Debug)]
pub struct Gathered {
  pub from: SocketAddr,
  pub to: Option<IpAddr>,
  pub datagrams: Datagram,
}

impl AsFd for Socket {
  fn as_fd(&self) -> BorrowedFd<'_> {
    self.socket.as_fd()
  }
}

thread_local! {
  /// For sockets with only one other side. There are too many of them for a room each.
  static SHARED: Cell<Option<Room>> = const { Cell::new(None) };
}

/// Batches that one session takes with one call.
const SHARED_ROOM: usize = 16;

/// A room that goes back to the others afterwards.
pub struct Lent(Option<Room>);

impl Lent {
  fn new() -> Self {
    let room = SHARED.take();
    Self(Some(room.unwrap_or_else(|| Room::new(SHARED_ROOM))))
  }

  pub fn gathered(&self) -> impl Iterator<Item = Gathered> {
    self.0.iter().flat_map(Room::gathered)
  }
}

impl Drop for Lent {
  fn drop(&mut self) {
    SHARED.set(self.0.take());
  }
}

impl Batch<'_> {
  /// Whether `next` can go behind the bytes of this batch, of which there are `filled` by now. Only
  /// the last datagram may be shorter than the others.
  fn may_go_on(&self, filled: usize, next: &Self) -> bool {
    (self.from, self.to, self.congestion) == (next.from, next.to, next.congestion)
      && self.length <= LONGEST_TOGETHER
      && filled > 0
      && filled.is_multiple_of(self.length)
      && !next.bytes.is_empty()
      && (next.length == self.length || next.bytes.len() < self.length)
      && filled + next.bytes.len() <= MOST_TOGETHER
  }
}

impl Datagram {
  #[must_use]
  pub fn single(bytes: Bytes) -> Self {
    Self {
      length: bytes.len().max(1),
      bytes,
      congestion: None,
    }
  }

  /// Several with the same length, except for the last.
  #[must_use]
  pub fn together(bytes: Bytes, length: usize) -> Self {
    Self {
      length: length.max(1),
      bytes,
      congestion: None,
    }
  }

  pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
    self.bytes.chunks(self.length)
  }

  #[must_use]
  pub fn count(&self) -> u64 {
    count(&self.bytes, self.length)
  }

  /// The first datagram with something in front of it, then the others.
  #[must_use]
  pub fn with_start(&self, start: &[u8]) -> (Self, Option<Self>) {
    let cut = self.length.min(self.bytes.len());
    let first = [start, self.bytes.get(..cut).unwrap_or_default()].concat();
    let rest = self.bytes.slice(cut..);
    let rest = (!rest.is_empty()).then(|| Self {
      bytes: rest,
      ..self.clone()
    });
    (Self::single(first.into()), rest)
  }

  fn as_pieces(&self) -> Pieces<'_> {
    (&self.bytes, self.length, self.congestion)
  }
}

type Pieces<'a> = (&'a [u8], usize, Option<EcnCodepoint>);

fn count(bytes: &[u8], length: usize) -> u64 {
  u64::try_from(bytes.len().div_ceil(length.max(1)).max(1)).unwrap_or(u64::MAX)
}

impl Socket {
  /// # Errors
  /// When the system refuses an option that every UDP socket has.
  pub fn new(socket: UdpSocket) -> io::Result<Self> {
    let state = UdpSocketState::new(UdpSockRef::from(&socket))?;
    let is_ipv4 = socket.local_addr()?.is_ipv4();
    allow_fragments(&socket, is_ipv4)?;
    let peer = socket.peer_addr().ok();
    Ok(Self {
      socket,
      state,
      peer,
    })
  }

  /// Another handle for a socket that QUIC has, only for sending. Its options stay as they are.
  ///
  /// # Errors
  /// Like [`Self::new`].
  pub fn beside_quic(socket: std::net::UdpSocket) -> io::Result<Self> {
    let socket = UdpSocket::from_std(socket)?;
    let state = UdpSocketState::new(UdpSockRef::from(&socket))?;
    Ok(Self {
      socket,
      state,
      peer: None,
    })
  }

  /// # Errors
  /// When the system doesn't say.
  pub fn local_addr(&self) -> io::Result<SocketAddr> {
    self.socket.local_addr()
  }

  /// The same with memory that is only taken once something is there.
  ///
  /// # Errors
  /// Like [`Self::receive`].
  pub async fn receive_shared(&self) -> io::Result<Lent> {
    loop {
      self.socket.readable().await?;
      let mut lent = Lent::new();
      let Some(room) = &mut lent.0 else { continue };
      let received = self
        .socket
        .try_io(Interest::READABLE, || self.receive_now(room));
      match received {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
        result => return result.map(|()| lent),
      }
    }
  }

  fn receive_now(&self, room: &mut Room) -> io::Result<()> {
    room.filled = 0;
    let mut slices: Vec<IoSliceMut<'_>> = room
      .memory
      .chunks_mut(LARGEST)
      .map(IoSliceMut::new)
      .collect();
    let socket = UdpSockRef::from(&self.socket);
    room.filled = self.state.recv(socket, &mut slices, &mut room.about)?;
    Ok(())
  }

  /// Waits for datagrams and takes as many as there are, and as fit.
  ///
  /// # Errors
  /// On a socket with only one other side, also when that one isn't there.
  pub async fn receive(&self, room: &mut Room) -> io::Result<()> {
    let receive = || self.receive_now(room);
    self.socket.async_io(Interest::READABLE, receive).await
  }

  /// Sends datagrams to a client, from the address of ours that it knows.
  ///
  /// # Errors
  /// When the system can't send them, for example because they are too long.
  pub async fn answer(
    &self,
    datagram: &Datagram,
    to: SocketAddr,
    from: Option<IpAddr>,
  ) -> io::Result<()> {
    self.send(datagram.as_pieces(), to, from).await
  }

  /// Sends datagrams on a socket with only one other side.
  ///
  /// # Errors
  /// Also when an earlier one found nobody there.
  pub async fn pass_on(&self, datagram: &Datagram) -> io::Result<()> {
    if cfg!(target_os = "linux")
      && let Some(to) = self.peer
    {
      return self.send(datagram.as_pieces(), to, None).await;
    }
    // Other systems refuse an address on such a socket.
    if datagram.bytes.is_empty() {
      return self.socket.send(&[]).await.map(drop);
    }
    for one in datagram.bytes.chunks(datagram.length) {
      self.socket.send(one).await?;
    }
    Ok(())
  }

  async fn send(
    &self,
    (bytes, length, congestion): Pieces<'_>,
    to: SocketAddr,
    from: Option<IpAddr>,
  ) -> io::Result<()> {
    let most = if length > LONGEST_TOGETHER {
      1
    } else {
      let most = self.state.max_gso_segments();
      most.min(MOST_TOGETHER / length.max(1)).max(1)
    };
    let send = async |bytes: &[u8]| {
      let transmit = Transmit {
        destination: to,
        ecn: congestion,
        contents: bytes,
        segment_size: (bytes.len() > length).then_some(length),
        src_ip: from,
      };
      let send = || {
        self
          .state
          .try_send(UdpSockRef::from(&self.socket), &transmit)
      };
      self.socket.async_io(Interest::WRITABLE, send).await
    };
    if bytes.is_empty() {
      return send(bytes).await;
    }
    for together in bytes.chunks(length.saturating_mul(most)) {
      let sent = send(together).await;
      if sent.is_err() && together.len() > length {
        // This network can't take them together.
        for one in together.chunks(length) {
          send(one).await?;
        }
      } else {
        sent?;
      }
    }
    Ok(())
  }
}

/// QUIC wants to know when a datagram is too long for the network. Everybody else, such as DNS,
/// wants the system to cut it into pieces, as usual.
#[cfg(target_os = "linux")]
fn allow_fragments(socket: &UdpSocket, is_ipv4: bool) -> io::Result<()> {
  use nix::sys::socket::{setsockopt, sockopt::Ipv6DontFrag};
  use rustix::net::sockopt::{
    Ipv4PathMtuDiscovery, Ipv6PathMtuDiscovery, set_ip_mtu_discover, set_ipv6_mtu_discover,
  };
  if is_ipv4 {
    set_ip_mtu_discover(socket, Ipv4PathMtuDiscovery::WANT)?;
  } else {
    set_ipv6_mtu_discover(socket, Ipv6PathMtuDiscovery::WANT)?;
    setsockopt(socket, Ipv6DontFrag, &false)?;
  }
  Ok(())
}

#[cfg(target_vendor = "apple")]
fn allow_fragments(socket: &UdpSocket, is_ipv4: bool) -> io::Result<()> {
  use nix::sys::socket::setsockopt;
  use nix::sys::socket::sockopt::{IpDontFrag, Ipv6DontFrag};
  if is_ipv4 {
    setsockopt(socket, IpDontFrag, &false)?;
  } else {
    setsockopt(socket, Ipv6DontFrag, &false)?;
  }
  Ok(())
}

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
fn allow_fragments(_: &UdpSocket, _: bool) -> io::Result<()> {
  Ok(())
}

#[cfg(test)]
mod tests {
  use std::time::Duration;

  use tokio::time::timeout;

  use super::*;

  async fn socket(address: &str) -> Socket {
    let socket = UdpSocket::bind(address).await.expect("a port");
    Socket::new(socket).expect("a socket")
  }

  /// Everything that comes until it is quiet.
  async fn all(socket: &Socket) -> Vec<Vec<u8>> {
    let (mut all, mut room) = (Vec::new(), Room::new(4));
    let quiet = Duration::from_millis(100);
    while let Ok(Ok(())) = timeout(quiet, socket.receive(&mut room)).await {
      for came in room.gathered() {
        let Datagram { bytes, length, .. } = &came.datagrams;
        let before = all.len();
        match &bytes[..] {
          [] => all.push(Vec::new()),
          bytes => all.extend(bytes.chunks(*length).map(<[u8]>::to_vec)),
        }
        let count = u64::try_from(all.len() - before).expect("a number");
        assert_eq!(came.datagrams.count(), count);
      }
    }
    all
  }

  #[tokio::test]
  async fn datagrams_keep_their_borders() {
    let (here, there) = (socket("127.0.0.1:0").await, socket("127.0.0.1:0").await);
    let to = there.local_addr().expect("an address");
    let together = Datagram {
      bytes: Bytes::from(vec![7; 2500]),
      length: 1000,
      congestion: None,
    };
    here.answer(&together, to, None).await.expect("sent");
    let empty = Datagram::single(Bytes::new());
    here.answer(&empty, to, None).await.expect("sent");
    let lengths: Vec<usize> = all(&there).await.iter().map(Vec::len).collect();
    assert_eq!(lengths, [1000, 1000, 500, 0]);
  }

  /// Many come with one call only on Linux.
  #[cfg(target_os = "linux")]
  #[tokio::test]
  async fn what_one_client_sent_in_a_row_stays_together() {
    let (here, there) = (socket("127.0.0.1:0").await, socket("127.0.0.1:0").await);
    let to = there.local_addr().expect("an address");
    for length in [100, 100, 100, 40, 100, 0, 100, 200] {
      let one = Datagram::single(Bytes::from(vec![7; length]));
      here.answer(&one, to, None).await.expect("sent");
    }
    let mut room = Room::new(32);
    there.receive(&mut room).await.expect("datagrams");
    let gathered = room.gathered().map(|came| came.datagrams);
    let seen: Vec<_> = gathered.map(|all| (all.count(), all.bytes.len())).collect();
    assert_eq!(seen, [(4, 340), (1, 100), (1, 0), (1, 100), (1, 200)]);
  }

  #[tokio::test]
  async fn long_datagrams_go_through_in_one() {
    // Longer than any packet of a real network, and than what the Mac allows by default.
    let long = Bytes::from(vec![7; 9000]);
    // Some computers have no IPv6.
    let has_ipv6 = UdpSocket::bind("[::1]:0").await.is_ok();
    for address in ["127.0.0.1:0", "[::1]:0"]
      .iter()
      .take(1 + usize::from(has_ipv6))
    {
      let (here, there) = (socket(address).await, socket(address).await);
      let to = there.local_addr().expect("an address");
      let datagram = Datagram::single(long.clone());
      here.answer(&datagram, to, None).await.expect("sent");
      let got = all(&there).await;
      assert_eq!(got.iter().map(Vec::len).collect::<Vec<_>>(), [9000]);
    }
  }

  #[cfg(target_os = "linux")]
  #[tokio::test]
  async fn answers_come_from_the_address_that_was_asked() {
    let server = socket("0.0.0.0:0").await;
    let port = server.local_addr().expect("an address").port();
    // On Linux, everything that starts with 127 belongs to this computer.
    let asked: SocketAddr = format!("127.0.0.77:{port}").parse().expect("an address");
    let client = socket("127.0.0.1:0").await;
    let question = Datagram::single(Bytes::from_static(b"?"));
    let sent = client.answer(&question, asked, None).await;
    sent.expect("sent");
    let mut room = Room::new(1);
    server.receive(&mut room).await.expect("a question");
    let came = room.gathered().next().expect("one");
    assert_eq!(came.to, Some(asked.ip()));
    let sent = server.answer(&came.datagrams, came.from, came.to).await;
    sent.expect("sent");
    let mut room = Room::new(1);
    client.receive(&mut room).await.expect("an answer");
    assert_eq!(room.gathered().next().expect("one").from, asked);
  }

  #[test]
  fn something_in_front_only_changes_the_first() {
    let datagram = Datagram {
      bytes: Bytes::from_static(b"aabbc"),
      length: 2,
      congestion: None,
    };
    let (first, rest) = datagram.with_start(b"head");
    assert_eq!(&first.bytes[..], b"headaa");
    let rest = rest.expect("two more");
    assert_eq!((&rest.bytes[..], rest.count()), (&b"bbc"[..], 2));
    let single = Datagram::single(Bytes::from_static(b"x"));
    assert!(single.with_start(b"").1.is_none());
  }
}
