//! Datagrams that arrived at one gateway and belong to another one. They go over UDP to the same
//! port as everything else, encrypted, and get lost as datagrams do.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket as StdSocket};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use limentin_base::Name;
use tokio::net::UdpSocket;

use crate::lock;
use crate::secret::Secrets;

/// The run of the sender and the number of the datagram stand in front of it, for all to read.
const HEAD: usize = 16;
/// The longest that UDP can carry.
pub const LONGEST: usize = 65_535;
/// How far back a datagram may be that the network has overtaken. Older ones could be copies.
const LATE: u64 = 8192;

/// A datagram of a client, or an answer to one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Carried<'a> {
  /// Says to whoever carries it which way it goes.
  pub kind: u8,
  /// Of the gateway, where the client sends to.
  pub port: u16,
  pub client: SocketAddr,
  /// The address of the gateway, where the system says it.
  pub to: Option<IpAddr>,
  pub bytes: &'a [u8],
}

impl<'a> Carried<'a> {
  pub fn write(&self, out: &mut Vec<u8>) {
    out.push(self.kind);
    out.extend(self.port.to_be_bytes());
    out.extend(self.client.port().to_be_bytes());
    write_address(out, Some(self.client.ip()));
    write_address(out, self.to);
    out.extend(self.bytes);
  }

  #[must_use]
  pub fn read(bytes: &'a [u8]) -> Option<Self> {
    let (kind, rest) = bytes.split_first()?;
    let (port, rest) = rest.split_first_chunk()?;
    let (client_port, rest) = rest.split_first_chunk()?;
    let (client, rest) = read_address(rest)?;
    let (to, bytes) = read_address(rest)?;
    Some(Self {
      kind: *kind,
      port: u16::from_be_bytes(*port),
      client: SocketAddr::new(client?, u16::from_be_bytes(*client_port)),
      to,
      bytes,
    })
  }
}

fn write_address(out: &mut Vec<u8>, address: Option<IpAddr>) {
  match address {
    None => out.push(0),
    Some(IpAddr::V4(address)) => {
      out.push(4);
      out.extend(address.octets());
    }
    Some(IpAddr::V6(address)) => {
      out.push(6);
      out.extend(address.octets());
    }
  }
}

fn read_address(bytes: &[u8]) -> Option<(Option<IpAddr>, &[u8])> {
  let (kind, rest) = bytes.split_first()?;
  match kind {
    0 => Some((None, rest)),
    4 => {
      let (address, rest) = rest.split_first_chunk::<4>()?;
      Some((Some(IpAddr::from(*address)), rest))
    }
    6 => {
      let (address, rest) = rest.split_first_chunk::<16>()?;
      Some((Some(IpAddr::from(*address)), rest))
    }
    _ => None,
  }
}

/// The key of one run of a gateway. It counts its datagrams, so no number comes twice.
fn key_of(secrets: &Secrets, run: u64) -> Option<LessSafeKey> {
  let key = secrets.key(&format!("datagrams of {run:016x}"));
  let key = UnboundKey::new(&AES_256_GCM, &key).ok()?;
  Some(LessSafeKey::new(key))
}

fn nonce_of(number: u64) -> Nonce {
  let mut nonce = [0; 12];
  if let Some(end) = nonce.last_chunk_mut() {
    *end = number.to_be_bytes();
  }
  Nonce::assume_unique_for_key(nonce)
}

struct Peer {
  name: Name,
  /// The same secret can be the first one here and another one there.
  keys: Vec<LessSafeKey>,
  highest: u64,
}

/// The way for datagrams of this gateway.
pub struct Relay {
  socket: UdpSocket,
  run: u64,
  key: LessSafeKey,
  number: AtomicU64,
  secrets: Secrets,
  /// By their run, which is only known of gateways that showed who they are.
  peers: Mutex<HashMap<u64, Peer>>,
}

impl Relay {
  pub fn new(address: SocketAddr, run: u64, secrets: &Secrets) -> std::io::Result<Self> {
    let socket = StdSocket::bind(address)?;
    socket.set_nonblocking(true)?;
    let key = key_of(secrets, run);
    Ok(Self {
      socket: UdpSocket::from_std(socket)?,
      run,
      key: key.ok_or_else(|| std::io::Error::other("no key for datagrams"))?,
      number: AtomicU64::new(1),
      secrets: secrets.clone(),
      peers: Mutex::default(),
    })
  }

  /// This gateway has shown who it is.
  pub fn meet(&self, name: &Name, run: u64) {
    let mut peers = lock(&self.peers);
    peers.retain(|other, peer| *other == run || peer.name != *name);
    peers.entry(run).or_insert_with(|| {
      let keys = self.secrets.each().into_iter();
      Peer {
        name: name.clone(),
        keys: keys.filter_map(|one| key_of(&one, run)).collect(),
        highest: 0,
      }
    });
  }

  fn close(&self, carried: &Carried<'_>) -> Option<Vec<u8>> {
    let number = self.number.fetch_add(1, Ordering::Relaxed);
    let mut out = Vec::with_capacity(HEAD + carried.bytes.len() + 64);
    out.extend(self.run.to_be_bytes());
    out.extend(number.to_be_bytes());
    let mut rest = Vec::with_capacity(carried.bytes.len() + 64);
    carried.write(&mut rest);
    let head = Aad::from(out.as_slice());
    let nonce = nonce_of(number);
    let closed = self.key.seal_in_place_append_tag(nonce, head, &mut rest);
    closed.ok()?;
    out.append(&mut rest);
    Some(out)
  }

  fn open<'a>(&self, bytes: &'a mut [u8]) -> Option<(Name, Carried<'a>)> {
    let (head, rest) = bytes.split_at_mut_checked(HEAD)?;
    let run = u64::from_be_bytes(*head.first_chunk()?);
    let number = u64::from_be_bytes(*head.last_chunk()?);
    let mut peers = lock(&self.peers);
    let peer = peers.get_mut(&run)?;
    if number.saturating_add(LATE) < peer.highest {
      return None;
    }
    let mut keys = peer.keys.iter();
    // Opening destroys what doesn't fit, so with several keys each gets a copy.
    let length = loop {
      let key = keys.next()?;
      let mut copy = rest.to_vec();
      let opened = key.open_in_place(nonce_of(number), Aad::from(&*head), &mut copy);
      if let Ok(opened) = opened {
        let length = opened.len();
        rest.get_mut(..length)?.copy_from_slice(opened);
        break length;
      }
    };
    peer.highest = peer.highest.max(number);
    let name = peer.name.clone();
    Some((name, Carried::read(rest.get(..length)?)?))
  }

  /// `false` when it is lost at once.
  pub fn send(&self, to: SocketAddr, carried: &Carried<'_>) -> bool {
    let closed = self.close(carried);
    closed.is_some_and(|bytes| self.socket.try_send_to(&bytes, to).is_ok())
  }

  /// The next one from another gateway.
  pub async fn receive<'a>(&self, room: &'a mut [u8]) -> Option<(Name, Carried<'a>)> {
    let (length, _) = self.socket.recv_from(room).await.ok()?;
    self.open(room.get_mut(..length)?)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn secrets(text: &str) -> Secrets {
    Secrets::from_text(text.as_bytes()).expect("secrets")
  }

  fn relay(run: u64, secrets: &Secrets) -> Relay {
    Relay::new(([127, 0, 0, 1], 0).into(), run, secrets).expect("a relay")
  }

  const CARRIED: Carried<'_> = Carried {
    kind: 1,
    port: 443,
    client: SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 7)), 5555),
    to: Some(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
    bytes: b"a packet",
  };

  #[tokio::test]
  async fn only_a_gateway_that_has_shown_itself_is_heard() {
    let (old, new) = (
      "0123456789abcdef0123456789abcdef",
      "fedcba9876543210fedcba9876543210",
    );
    // One of them has the new secret first already.
    let one = relay(1, &secrets(&format!("{old}\n{new}")));
    let other = relay(2, &secrets(&format!("{new}\n{old}")));
    let stranger = relay(1, &secrets("ffffffffffffffffffffffffffffffff"));
    let name = Name::try_from("one").expect("a name");
    let closed = one.close(&CARRIED).expect("a datagram");
    assert_eq!(other.open(&mut closed.clone()), None);
    other.meet(&name, 1);
    let mut copy = closed.clone();
    assert_eq!(other.open(&mut copy), Some((name, CARRIED)));
    let mut strange = stranger.close(&CARRIED).expect("a datagram");
    assert_eq!(other.open(&mut strange), None);
    for length in 0..closed.len() {
      let mut cut = closed.get(..length).expect("a part").to_vec();
      assert_eq!(other.open(&mut cut), None);
    }
    for index in 0..closed.len() {
      let mut changed = closed.clone();
      *changed.get_mut(index).expect("a byte") ^= 1;
      assert_eq!(other.open(&mut changed), None);
    }
    // A copy that comes much later.
    one.number.store(LATE + 10, Ordering::Relaxed);
    let mut late = one.close(&CARRIED).expect("a datagram");
    assert!(other.open(&mut late).is_some());
    assert_eq!(other.open(&mut closed.clone()), None);
  }

  #[test]
  fn what_is_cut_is_not_read() {
    let mut whole = Vec::new();
    CARRIED.write(&mut whole);
    assert_eq!(Carried::read(&whole), Some(CARRIED));
    let head = whole.len() - CARRIED.bytes.len();
    for length in 0..head {
      assert_eq!(Carried::read(whole.get(..length).expect("a part")), None);
    }
  }
}
