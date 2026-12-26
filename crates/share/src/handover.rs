//! One process of the gateway takes over from another one on the same computer, for an upgrade of
//! the program. The new one gets the open addresses themselves, so no client finds them closed, and
//! everything that a gateway tells others. Then the old one only finishes what it has. Until it
//! ends, it gets the datagrams that belong to its connections from the new one.

use std::collections::HashMap;
use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::Duration;

use limentin_cluster::Carried;
use limentin_proxy::{Moved, Place, Purpose, Sockets};
use rustix::net::{
  RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage,
  SendFlags, recvmsg, sendmsg,
};
use serde::{Deserialize, Serialize};

use crate::said::{News, Version};

/// How long the other process may be silent before it has everything. The new one opens all files
/// of the config in that time.
const PATIENCE: Duration = Duration::from_secs(60);
/// Sessions, sticky clients and the like can be many. In bytes.
const LONGEST: u32 = 1024 * 1024 * 1024;
/// Datagrams on their way to the old process. More are lost, as in a full network.
const WAITING: usize = 4096;

const TO_CONNECTION: u8 = 1;
const TO_CALL: u8 = 2;

/// What stands in front of each message.
const TELL: u8 = 1;
const READY: u8 = 2;
const DATAGRAM: u8 = 3;

/// What the new process gets first. The open addresses follow, in this order.
#[derive(Deserialize, Serialize)]
pub struct Will {
  /// Newest first.
  pub versions: Vec<Version>,
  run: [u8; 8],
  /// Addresses that move between gateways, and since when they are here.
  #[serde(default)]
  has: Vec<(IpAddr, u64)>,
  news: Vec<News>,
  places: Vec<(String, SocketAddr)>,
}

/// The other process.
pub struct Line(UnixStream);

impl Line {
  /// # Errors
  /// When the connection is gone already.
  pub fn new(stream: UnixStream) -> io::Result<Self> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(PATIENCE))?;
    stream.set_write_timeout(Some(PATIENCE))?;
    Ok(Self(stream))
  }

  fn send(&mut self, kind: u8, bytes: &[u8]) -> io::Result<()> {
    let length = u32::try_from(bytes.len()).map_err(io::Error::other)?;
    let mut message = Vec::with_capacity(bytes.len() + 5);
    message.push(kind);
    message.extend(length.to_be_bytes());
    message.extend(bytes);
    self.0.write_all(&message)
  }

  fn receive(&mut self) -> io::Result<(u8, Vec<u8>)> {
    let (mut kind, mut length) = ([0], [0; 4]);
    self.0.read_exact(&mut kind)?;
    self.0.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length);
    if length > LONGEST {
      return Err(io::Error::other("a message is too long"));
    }
    let mut bytes = Vec::new();
    let read = (&self.0).take(length.into()).read_to_end(&mut bytes)?;
    if u32::try_from(read).ok() != Some(length) {
      return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let [kind] = kind;
    Ok((kind, bytes))
  }

  fn send_socket(&self, socket: BorrowedFd<'_>) -> io::Result<()> {
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut about = SendAncillaryBuffer::new(&mut space);
    let sockets = [socket];
    if !about.push(SendAncillaryMessage::ScmRights(&sockets)) {
      return Err(io::Error::other("no room for a socket"));
    }
    // A socket can't go alone.
    let sent = sendmsg(
      self.0.as_fd(),
      &[IoSlice::new(&[0])],
      &mut about,
      SendFlags::empty(),
    )?;
    if sent == 1 {
      Ok(())
    } else {
      Err(io::ErrorKind::WriteZero.into())
    }
  }

  fn receive_socket(&self) -> io::Result<OwnedFd> {
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut about = RecvAncillaryBuffer::new(&mut space);
    let mut byte = [0];
    let mut room = [IoSliceMut::new(&mut byte)];
    recvmsg(self.0.as_fd(), &mut room, &mut about, RecvFlags::empty())?;
    let sockets = about.drain().filter_map(|message| match message {
      RecvAncillaryMessage::ScmRights(sockets) => Some(sockets),
      _ => None,
    });
    let socket = sockets.flatten().next();
    let socket = socket.ok_or_else(|| io::Error::other("a socket is missing"))?;
    // Programs that this one starts don't need it.
    rustix::io::fcntl_setfd(&socket, rustix::io::FdFlags::CLOEXEC)?;
    Ok(socket)
  }

  /// The old process gives everything it has.
  pub(crate) fn bequeath(
    &mut self,
    versions: Vec<Version>,
    run: [u8; 8],
    has: Vec<(IpAddr, u64)>,
    news: Vec<News>,
    sockets: &[(Place, OwnedFd)],
  ) -> io::Result<()> {
    let places = sockets.iter();
    let places = places.map(|((purpose, address), _)| (purpose.name().to_owned(), *address));
    let will = Will {
      versions,
      run,
      has,
      news,
      places: places.collect(),
    };
    self.send(TELL, &serde_json::to_vec(&will)?)?;
    for (_, socket) in sockets {
      self.send_socket(socket.as_fd())?;
    }
    Ok(())
  }

  /// What comes from the new process until it is ready. Then it says its process id.
  pub(crate) fn wait_until_ready(&mut self, came: impl Fn(bool, Moved<'_>)) -> io::Result<u32> {
    loop {
      let (kind, bytes) = self.receive()?;
      match kind {
        READY => {
          let id = bytes.first_chunk();
          let id = id.ok_or(io::ErrorKind::InvalidData)?;
          return Ok(u32::from_be_bytes(*id));
        }
        DATAGRAM => read_datagram(&bytes, &came),
        _ => {}
      }
    }
  }

  /// The last news of the old process. After that, it only listens.
  pub(crate) fn say_goodbye(
    mut self,
    news: &[News],
    came: impl Fn(bool, Moved<'_>) + Send + 'static,
  ) -> io::Result<()> {
    self.send(TELL, &serde_json::to_vec(news)?)?;
    self.0.set_read_timeout(None)?;
    // It ends with the process, or with the new one.
    std::thread::Builder::new()
      .name("handover".to_owned())
      .spawn(move || {
        while let Ok((kind, bytes)) = self.receive() {
          if kind == DATAGRAM {
            read_datagram(&bytes, &came);
          }
        }
      })?;
    Ok(())
  }
}

fn read_datagram(bytes: &[u8], came: &impl Fn(bool, Moved<'_>)) {
  if let Some(carried) = Carried::read(bytes) {
    let moved = Moved {
      port: carried.port,
      client: carried.client,
      to: carried.to,
      bytes: carried.bytes,
    };
    came(carried.kind == TO_CALL, moved);
  }
}

/// Everything from the old process, for a new one that begins.
pub struct Inheritance {
  pub versions: Vec<Version>,
  pub run: [u8; 8],
  pub sockets: Sockets,
  pub(crate) has: Vec<(IpAddr, u64)>,
  pub(crate) news: Vec<News>,
  pub(crate) line: Line,
}

impl Inheritance {
  /// Asks the old process at this socket, which it has opened for that.
  ///
  /// # Errors
  /// When something is missing. Then the old process goes on as before.
  pub fn receive(socket: &Path) -> io::Result<Self> {
    let mut line = Line::new(UnixStream::connect(socket)?)?;
    let (_, will) = line.receive()?;
    let will: Will = serde_json::from_slice(&will)?;
    let mut sockets = HashMap::new();
    for (purpose, address) in will.places {
      let socket = line.receive_socket()?;
      if let Some(purpose) = Purpose::of(&purpose) {
        sockets.insert((purpose, address), socket);
      }
    }
    Ok(Self {
      versions: will.versions,
      run: will.run,
      sockets: Sockets::given(sockets),
      has: will.has,
      news: will.news,
      line,
    })
  }
}

enum Order {
  Datagram(Vec<u8>),
  Ready(u32),
}

/// The process that this one replaces, as long as it is there.
pub struct Older(SyncSender<Order>);

/// Where its last news come from.
pub struct Last(Line);

impl Older {
  pub(crate) fn new(line: Line) -> io::Result<(Self, Last)> {
    let last = Last(Line(line.0.try_clone()?));
    let (sender, orders) = sync_channel(WAITING);
    std::thread::Builder::new()
      .name("handover".to_owned())
      .spawn(move || send_all(line, &orders))?;
    Ok((Self(sender), last))
  }

  /// `false` when it is gone.
  pub(crate) fn pass(&self, for_calls: bool, moved: Moved<'_>) -> bool {
    let kind = if for_calls { TO_CALL } else { TO_CONNECTION };
    let mut bytes = Vec::with_capacity(moved.bytes.len() + 64);
    crate::carried(kind, moved).write(&mut bytes);
    let sent = self.0.try_send(Order::Datagram(bytes));
    !matches!(sent, Err(std::sync::mpsc::TrySendError::Disconnected(_)))
  }

  /// From now on, this process has everything.
  pub(crate) fn say_ready(&self) -> bool {
    self.0.send(Order::Ready(std::process::id())).is_ok()
  }
}

fn send_all(mut line: Line, orders: &Receiver<Order>) {
  for order in orders {
    let sent = match order {
      Order::Datagram(bytes) => line.send(DATAGRAM, &bytes),
      Order::Ready(id) => line.send(READY, &id.to_be_bytes()),
    };
    if sent.is_err() {
      return;
    }
  }
}

impl Last {
  pub(crate) fn receive(mut self) -> io::Result<Vec<News>> {
    let (_, news) = self.0.receive()?;
    Ok(crate::said::read_news(&news))
  }
}

#[cfg(test)]
mod tests {
  use std::sync::{Arc, Mutex};

  use super::*;

  #[test]
  fn a_process_gives_its_addresses_and_gets_what_belongs_to_it() {
    let (old, new) = UnixStream::pair().expect("a pair");
    let mut old = Line::new(old).expect("a line");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("an address");
    let sockets = vec![((Purpose::Tcp, address), OwnedFd::from(listener))];
    old
      .bequeath(
        vec![Version::default()],
        [7; 8],
        Vec::new(),
        Vec::new(),
        &sockets,
      )
      .expect("a will");
    drop(sockets);

    let mut new = Line::new(new).expect("a line");
    let (_, will) = new.receive().expect("a will");
    let will: Will = serde_json::from_slice(&will).expect("a will");
    assert_eq!((will.run, will.versions.len()), ([7; 8], 1));
    assert_eq!(will.places, [("tcp".to_owned(), address)]);
    let listener = std::net::TcpListener::from(new.receive_socket().expect("a socket"));
    let _client = std::net::TcpStream::connect(address).expect("it is open");
    listener.accept().expect("a client");

    let (older, last) = Older::new(new).expect("a thread");
    let client = "192.0.2.1:5".parse().expect("an address");
    let moved = |bytes| Moved {
      port: 443,
      client,
      to: None,
      bytes,
    };
    assert!(older.pass(false, moved(b"one")));
    assert!(older.say_ready());
    assert!(older.pass(true, moved(b"two")));
    let came = Arc::new(Mutex::new(Vec::new()));
    let hear = {
      let came = Arc::clone(&came);
      move |for_calls, moved: Moved<'_>| {
        assert_eq!((moved.client, moved.port), (client, 443));
        let mut came = came.lock().expect("a lock");
        came.push((for_calls, moved.bytes.to_vec()));
      }
    };
    let id = old.wait_until_ready(&hear).expect("it is ready");
    assert_eq!(id, std::process::id());
    old.say_goodbye(&[News::Uses(5)], hear).expect("a goodbye");
    let last = last.receive().expect("news");
    assert!(matches!(last.as_slice(), [News::Uses(5)]));
    for _ in 0..200 {
      if came.lock().expect("a lock").len() == 2 {
        break;
      }
      std::thread::sleep(Duration::from_millis(10));
    }
    let expected = [(false, b"one".to_vec()), (true, b"two".to_vec())];
    assert_eq!(*came.lock().expect("a lock"), expected);
  }

  #[test]
  fn nonsense_is_an_error() {
    let (one, other) = UnixStream::pair().expect("a pair");
    let mut line = Line::new(one).expect("a line");
    (&other).write_all(&[1, 255, 255, 255, 255]).expect("bytes");
    line.receive().expect_err("too long");
    (&other).write_all(&[1, 0, 0, 0, 9, 1]).expect("bytes");
    drop(other);
    line.receive().expect_err("cut");
  }
}
