//! Connection ids that name their gateway, so that a load balancer in front finds it without
//! keeping a table (draft-ietf-quic-load-balancers-22).

use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::cipher::{
  AES_128, DecryptingKey, DecryptionContext, EncryptingKey, UnboundCipherKey,
};
use aws_lc_rs::rand;
use limentin_config::ServerId;
use quinn::{ConnectionId, ConnectionIdGenerator};

/// The random part of an id without a key, in bytes.
const NONCE: usize = 8;
/// What a key encrypts at once, in bytes.
const BLOCK: usize = 16;

/// With fewer random bytes, two ids could be the same if the process had one of them.
const ENOUGH: usize = 6;
/// The process and the socket stand in front of them.
const WITH_SOCKET: usize = ENOUGH + 2;

/// Who made an id.
#[derive(Debug, Eq, PartialEq)]
pub enum Whose {
  Ours,
  /// Ours too, but of another socket with the same address.
  Neighbour(u8),
  /// Of another process with the same `server_id`.
  OtherProcess,
  /// For ids that a client made up, it is nonsense.
  Other(Vec<u8>),
}

/// Makes the ids of one gateway.
#[derive(Clone)]
pub struct Ids {
  /// Three bits for the configuration of the load balancer, and five for the length of the rest.
  first: u8,
  server: Vec<u8>,
  /// Tells the processes of one gateway apart when a new one replaces the old one.
  process: u8,
  /// Tells the sockets of one address apart.
  socket: u8,
  nonce: usize,
  key: Option<Arc<(EncryptingKey, DecryptingKey)>>,
}

impl Ids {
  /// Nothing if the library refuses the key.
  pub fn new(id: &ServerId, process: u8) -> Option<Self> {
    let nonce = if id.key.is_some() {
      BLOCK.checked_sub(id.id.len())?
    } else {
      NONCE
    };
    let length = u8::try_from(id.id.len() + nonce).ok()?;
    let key = match &id.key {
      None => None,
      Some(key) => {
        let key = || UnboundCipherKey::new(&AES_128, key).ok();
        let both = (
          EncryptingKey::ecb(key()?).ok()?,
          DecryptingKey::ecb(key()?).ok()?,
        );
        Some(Arc::new(both))
      }
    };
    Some(Self {
      first: (id.rotation << 5) | (length & 0b1_1111),
      server: id.id.clone(),
      process,
      socket: 0,
      nonce,
      key,
    })
  }

  /// For one of the sockets.
  pub fn of_socket(self, socket: u8) -> Self {
    Self { socket, ..self }
  }

  /// Whether an id has room for the number of a socket.
  pub fn have_sockets(&self) -> bool {
    self.nonce >= WITH_SOCKET
  }

  /// Of a whole id.
  pub fn length(&self) -> usize {
    1 + self.server.len() + self.nonce
  }

  pub fn whose(&self, id: &[u8]) -> Whose {
    let Some((first, rest)) = id.split_first() else {
      return Whose::Ours;
    };
    if *first != self.first {
      return Whose::Ours;
    }
    let mut rest = rest.to_vec();
    if let Some(key) = &self.key
      && key.1.decrypt(&mut rest, DecryptionContext::None).is_err()
    {
      return Whose::Ours;
    }
    let nonce = rest.split_off(self.server.len().min(rest.len()));
    if rest != self.server {
      return Whose::Other(rest);
    }
    match nonce.first() {
      Some(process) if self.nonce >= ENOUGH && *process != self.process => Whose::OtherProcess,
      Some(_) if self.have_sockets() => match nonce.get(1) {
        Some(socket) if *socket != self.socket => Whose::Neighbour(*socket),
        _ => Whose::Ours,
      },
      _ => Whose::Ours,
    }
  }

  fn make(&self, nonce: &[u8]) -> Vec<u8> {
    let mut rest = self.server.clone();
    rest.extend_from_slice(nonce);
    if let Some(key) = &self.key {
      // It only fails for what isn't one block. An id that nobody can read still works here.
      let _ = key.0.encrypt(&mut rest);
    }
    rest.insert(0, self.first);
    rest
  }
}

impl ConnectionIdGenerator for Ids {
  fn generate_cid(&mut self) -> ConnectionId {
    let mut nonce = vec![0; self.nonce];
    // Without chance from the system, no handshake works either.
    let _ = rand::fill(&mut nonce);
    if self.nonce >= ENOUGH
      && let Some(first) = nonce.first_mut()
    {
      *first = self.process;
    }
    if self.have_sockets()
      && let Some(second) = nonce.get_mut(1)
    {
      *second = self.socket;
    }
    ConnectionId::new(&self.make(&nonce))
  }

  fn cid_len(&self) -> usize {
    self.length()
  }

  fn cid_lifetime(&self) -> Option<Duration> {
    None
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
      .chars()
      .map(|digit| u8::try_from(digit.to_digit(16).expect("a digit")).expect("small"))
      .collect();
    let pairs = digits.as_chunks::<2>().0;
    pairs.iter().map(|[high, low]| high * 16 + low).collect()
  }

  fn ids(id: &str, key: Option<&str>, rotation: u8) -> Ids {
    of_process(id, key, rotation, 7)
  }

  fn of_process(id: &str, key: Option<&str>, rotation: u8, process: u8) -> Ids {
    let key = key.map(|key| hex(key).try_into().expect("16 bytes"));
    let id = ServerId {
      id: hex(id),
      key,
      rotation,
    };
    Ids::new(&id, process).expect("a good key")
  }

  #[test]
  fn an_id_says_which_socket_has_the_connection() {
    let mut second = ids("0a0b0c", None, 1).of_socket(1);
    let id = second.generate_cid();
    assert_eq!(second.whose(&id), Whose::Ours);
    let first = ids("0a0b0c", None, 1);
    assert_eq!(first.whose(&id), Whose::Neighbour(1));
    // A long id of the gateway leaves too little room.
    let key = Some("8f95f09245765f80256934e50c66207f");
    let mut full = ids("0a0b0c0d0e0f0a0b0c", key, 1).of_socket(1);
    assert!(!full.have_sockets() && first.have_sockets());
    let id = full.generate_cid();
    assert_eq!(full.of_socket(0).whose(&id), Whose::Ours);
  }

  /// From appendix B of the draft.
  #[test]
  fn ids_are_those_of_the_draft() {
    let mut open = ids("c4605e", None, 0);
    open.nonce = 4;
    open.first = 7;
    assert_eq!(open.make(&hex("4504cc4f")), hex("07c4605e4504cc4f"));
    let key = "8f95f09245765f80256934e50c66207f";
    let hidden = ids("ed793a51d49b8f5f", Some(key), 2);
    assert_eq!(
      hidden.make(&hex("ee080dbf48c0d1e5")),
      hex("504dd2d05a7b0de9b2b9907afb5ecf8cc3")
    );
  }

  #[test]
  fn another_gateway_reads_whose_it_is() {
    let key = Some("8f95f09245765f80256934e50c66207f");
    for key in [None, key] {
      let (mut one, other) = (ids("0a0b0c", key, 1), ids("0a0b0d", key, 1));
      let id = one.generate_cid();
      assert_eq!(one.whose(&id), Whose::Ours);
      assert_eq!(other.whose(&id), Whose::Other(vec![10, 11, 12]));
      assert_eq!(other.whose(&[]), Whose::Ours);
      assert_eq!(other.whose(&[0; 17]), Whose::Ours);
      let next = of_process("0a0b0c", key, 1, 8);
      assert_eq!(next.whose(&id), Whose::OtherProcess);
    }
  }

  #[test]
  fn ids_name_the_server_and_differ() {
    let mut ids = ids("0a0b", None, 1);
    let (one, other) = (ids.generate_cid(), ids.generate_cid());
    assert_ne!(one, other);
    assert_eq!((one.len(), ids.cid_len()), (11, 11));
    assert_eq!(one.get(..3), Some(&[0b0010_1010, 10, 11][..]));
  }
}
