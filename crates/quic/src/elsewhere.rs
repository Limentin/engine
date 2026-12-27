//! Several gateways can have the same address, and then a packet can reach the wrong one: after an
//! address moved, or when a client changed to another network. The id of the connection says whose
//! it is.

use std::collections::{HashMap, VecDeque};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock, Weak};
use std::task::{Context, Waker};
use std::time::{Duration, Instant};

use limentin_base::Name;
use quinn::udp::{RecvMeta, Transmit};

use crate::id::{Ids, Whose};
use crate::shared::SharedSocket;

/// Datagrams from others that QUIC hasn't read yet. More are lost, as in a full network.
const WAITING: usize = 4096;
/// Clients who come through others.
const MOST_WAYS: usize = 100_000;
/// QUIC gives up a client that is silent for so long.
const WAY_LASTS: Duration = Duration::from_secs(60);

/// A datagram between two gateways.
#[derive(Clone, Copy, Debug)]
pub struct Moved<'a> {
  /// Where the client sends to, on every gateway.
  pub port: u16,
  pub client: SocketAddr,
  pub to: Option<IpAddr>,
  pub bytes: &'a [u8],
}

/// The other gateways.
pub trait Elsewhere: Send + Sync {
  /// Gives it to the gateway with this id. `false` when that one isn't here.
  fn pass_on(&self, server: &[u8], moved: Moved<'_>) -> bool;

  /// Has an answer sent by the gateway at which its client arrives.
  fn send_back(&self, by: &Name, moved: Moved<'_>);

  /// Gives it to the process that this one replaces, if there is one. `for_calls` when it isn't
  /// QUIC.
  fn pass_to_older(&self, for_calls: bool, moved: Moved<'_>) -> bool;
}

/// All open addresses for QUIC, for datagrams that come through other gateways.
#[derive(Default)]
pub struct Ports {
  /// Of the many processes that a gateway has one after the other.
  process: u8,
  /// The next process reads from all sockets now.
  given_away: AtomicBool,
  /// By the port and the number of the socket.
  open: RwLock<HashMap<(u16, u8), Weak<SharedSocket>>>,
  elsewhere: OnceLock<Arc<dyn Elsewhere>>,
}

impl Ports {
  #[must_use]
  pub fn new(process: u8) -> Self {
    Self {
      process,
      ..Self::default()
    }
  }

  pub(crate) fn process(&self) -> u8 {
    self.process
  }

  /// From now on, datagrams only come from the next process. Answers still go out here.
  pub fn give_away(&self) {
    self.given_away.store(true, Ordering::Relaxed);
  }

  #[must_use]
  pub fn are_given_away(&self) -> bool {
    self.given_away.load(Ordering::Relaxed)
  }

  /// The next process got a datagram for one of our connections.
  pub fn came_back(&self, moved: Moved<'_>) {
    if let Some(socket) = self.find(moved) {
      socket.visitors.wait(moved);
    }
  }

  /// A datagram for a call that nobody here knows.
  pub fn ask_older(&self, moved: Moved<'_>) {
    if let Some(elsewhere) = self.elsewhere.get() {
      elsewhere.pass_to_older(true, moved);
    }
  }

  /// Only the first call counts.
  pub fn work_with(&self, elsewhere: Arc<dyn Elsewhere>) {
    let _ = self.elsewhere.set(elsewhere);
  }

  pub(crate) fn add(&self, port: u16, number: u8, socket: &Arc<SharedSocket>) {
    let mut open = self.open.write().unwrap_or_else(PoisonError::into_inner);
    open.insert((port, number), Arc::downgrade(socket));
  }

  /// The sockets with this port and their numbers. Every gateway has the same ports, unless the config
  /// gives each its own. Then it only works with a single one.
  fn all(&self, port: u16) -> Vec<(u8, Arc<SharedSocket>)> {
    let open = self.open.read().unwrap_or_else(PoisonError::into_inner);
    let there = open.iter();
    let there = there.filter_map(|((port, number), it)| Some((*port, *number, it.upgrade()?)));
    let mut there: Vec<_> = there.collect();
    if there.iter().any(|(its, ..)| *its == port) {
      there.retain(|(its, ..)| *its == port);
    } else if there
      .iter()
      .any(|(its, ..)| Some(*its) != there.first().map(|(its, ..)| *its))
    {
      there.clear();
    }
    let there = there.into_iter();
    there.map(|(_, number, socket)| (number, socket)).collect()
  }

  fn get(&self, port: u16, number: u8) -> Option<Arc<SharedSocket>> {
    let mut all = self.all(port).into_iter();
    all
      .find(|(its, _)| *its == number)
      .map(|(_, socket)| socket)
  }

  /// The socket that has the connection. Any of them can say it.
  fn find(&self, moved: Moved<'_>) -> Option<Arc<SharedSocket>> {
    let (_, any) = self.all(moved.port).into_iter().next()?;
    match any.visitors.whose(moved.bytes) {
      Whose::Neighbour(number) => self.get(moved.port, number),
      _ => Some(any),
    }
  }

  /// A datagram of a client arrived at the gateway `by`, and its connection is one of ours.
  pub fn came(&self, by: &Name, moved: Moved<'_>) {
    if let Some(socket) = self.find(moved) {
      socket.visitors.came(by, moved);
    }
  }

  /// Another gateway has an answer for a client who arrives here.
  pub fn answer(&self, moved: Moved<'_>) {
    if let Some((_, socket)) = self.all(moved.port).first() {
      // Without room, it is lost like in a full network.
      let _ = socket.socket.try_send(&Transmit {
        destination: moved.client,
        ecn: None,
        contents: moved.bytes,
        segment_size: None,
        src_ip: moved.to,
      });
    }
  }
}

struct Visit {
  client: SocketAddr,
  to: Option<IpAddr>,
  bytes: Vec<u8>,
}

/// Clients of this gateway who arrive at others.
pub struct Visitors {
  port: u16,
  /// How to read whose connection it is.
  ids: Option<Ids>,
  ports: Arc<Ports>,
  waiting: Mutex<(VecDeque<Visit>, Option<Waker>)>,
  /// By which gateway each one comes.
  ways: Mutex<HashMap<SocketAddr, (Name, Instant)>>,
  has_ways: AtomicBool,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The id of the connection to which a packet belongs, if the server chose it.
fn id_in(packet: &[u8], length: usize) -> Option<&[u8]> {
  let first = packet.first()?;
  if first & 0x80 == 0 {
    return packet.get(1..=length);
  }
  // Version, then the length of the id (RFC 8999).
  (usize::from(*packet.get(5)?) == length).then(|| packet.get(6..6 + length))?
}

impl Visitors {
  pub fn new(port: u16, ids: Option<Ids>, ports: Arc<Ports>) -> Self {
    Self {
      port,
      ids,
      ports,
      waiting: Mutex::default(),
      ways: Mutex::default(),
      has_ways: AtomicBool::new(false),
    }
  }

  fn whose(&self, packet: &[u8]) -> Whose {
    let whose = |ids: &Ids| Some(ids.whose(id_in(packet, ids.length())?));
    self.ids.as_ref().and_then(whose).unwrap_or(Whose::Ours)
  }

  /// Datagrams that came with one call, each with this length. `true` when they were for another
  /// gateway or for another socket.
  pub fn pass_on(&self, client: SocketAddr, to: Option<IpAddr>, bytes: &[u8], each: usize) -> bool {
    if self.has_ways.load(Ordering::Relaxed) {
      // It comes to us now.
      lock(&self.ways).remove(&client);
    }
    let whose = self.whose(bytes);
    if whose == Whose::Ours {
      return false;
    }
    let port = self.port;
    let moved = |bytes| Moved {
      port,
      client,
      to,
      bytes,
    };
    let mut all = bytes.chunks(each.max(1));
    if let Whose::Neighbour(number) = whose {
      // The client has another address than before, and so the system chose another socket.
      let neighbour = self.ports.get(port, number);
      if let Some(neighbour) = &neighbour {
        all.for_each(|one| neighbour.visitors.wait(moved(one)));
      }
      return neighbour.is_some();
    }
    let Some(elsewhere) = self.ports.elsewhere.get() else {
      return false;
    };
    let pass_one = |one| match &whose {
      Whose::Other(server) if elsewhere.pass_on(server, moved(one)) => true,
      _ => elsewhere.pass_to_older(false, moved(one)),
    };
    let is_there = all.next().is_some_and(pass_one);
    if is_there {
      for one in all {
        pass_one(one);
      }
    }
    is_there
  }

  fn came(&self, by: &Name, moved: Moved<'_>) {
    let now = Instant::now();
    {
      let mut ways = lock(&self.ways);
      if ways.len() >= MOST_WAYS && !ways.contains_key(&moved.client) {
        ways.retain(|_, (_, last)| now.duration_since(*last) < WAY_LASTS);
        if ways.len() >= MOST_WAYS {
          return;
        }
      }
      ways.insert(moved.client, (by.clone(), now));
    }
    self.has_ways.store(true, Ordering::Relaxed);
    self.wait(moved);
  }

  /// Until QUIC reads it.
  fn wait(&self, moved: Moved<'_>) {
    let mut waiting = lock(&self.waiting);
    if waiting.0.len() < WAITING {
      waiting.0.push_back(Visit {
        client: moved.client,
        to: moved.to,
        bytes: moved.bytes.to_vec(),
      });
    }
    if let Some(waker) = waiting.1.take() {
      waker.wake();
    }
  }

  /// Whether the socket belongs to the next process.
  pub fn is_given_away(&self) -> bool {
    self.ports.are_given_away()
  }

  /// Those that came through others, or it is told later when there are some.
  pub fn receive(
    &self,
    cx: &Context<'_>,
    buffers: &mut [IoSliceMut<'_>],
    about: &mut [RecvMeta],
  ) -> usize {
    let mut waiting = lock(&self.waiting);
    let mut count = 0;
    for (buffer, about) in buffers.iter_mut().zip(about.iter_mut()) {
      let Some(visit) = waiting.0.pop_front() else {
        break;
      };
      count += 1;
      let mut length = 0;
      if let Some(place) = buffer.get_mut(..visit.bytes.len()) {
        place.copy_from_slice(&visit.bytes);
        length = visit.bytes.len();
      }
      *about = RecvMeta {
        addr: visit.client,
        len: length,
        stride: length,
        ecn: None,
        dst_ip: visit.to,
      };
    }
    if count == 0 {
      waiting.1 = Some(cx.waker().clone());
    }
    count
  }

  /// `true` when the answer goes through another gateway.
  pub fn send_back(&self, transmit: &Transmit<'_>) -> bool {
    if !self.has_ways.load(Ordering::Relaxed) {
      return false;
    }
    let by = lock(&self.ways).get(&transmit.destination).cloned();
    let (Some((by, _)), Some(elsewhere)) = (by, self.ports.elsewhere.get()) else {
      return false;
    };
    let each = transmit.segment_size.unwrap_or(transmit.contents.len());
    for bytes in transmit.contents.chunks(each.max(1)) {
      let moved = Moved {
        port: self.port,
        client: transmit.destination,
        to: transmit.src_ip,
        bytes,
      };
      elsewhere.send_back(&by, moved);
    }
    true
  }
}

/// Sends as the socket does, or through another gateway.
pub fn send(socket: &SharedSocket, transmit: &Transmit<'_>) -> io::Result<()> {
  if socket.visitors.send_back(transmit) {
    return Ok(());
  }
  socket.socket.try_send(transmit)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn the_id_stands_behind_the_first_byte_or_behind_the_version() {
    let short = [0x40, 1, 2, 3, 9, 9];
    assert_eq!(id_in(&short, 3), Some(&[1, 2, 3][..]));
    let long = [0xe0, 0, 0, 0, 1, 3, 1, 2, 3, 0];
    assert_eq!(id_in(&long, 3), Some(&[1, 2, 3][..]));
    assert_eq!(id_in(&long, 4), None, "the client chose this one");
    for length in 0..4 {
      assert_eq!(id_in(short.get(..length).expect("a part"), 3), None);
    }
    for length in 0..9 {
      assert_eq!(id_in(long.get(..length).expect("a part"), 3), None);
    }
  }
}
