//! Connection ids that name their gateway, so that a load balancer in front finds it without
//! keeping a table (draft-ietf-quic-load-balancers-22).

use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::cipher::{AES_128, EncryptingKey, UnboundCipherKey};
use aws_lc_rs::rand;
use limentin_config::ServerId;
use quinn::{ConnectionId, ConnectionIdGenerator};

/// The random part of an id without a key, in bytes.
const NONCE: usize = 8;
/// What a key encrypts at once, in bytes.
const BLOCK: usize = 16;

/// Makes the ids of one gateway.
#[derive(Clone)]
pub struct Ids {
  /// Three bits for the configuration of the load balancer, and five for the length of the rest.
  first: u8,
  server: Vec<u8>,
  nonce: usize,
  key: Option<Arc<EncryptingKey>>,
}

impl Ids {
  /// Nothing if the library refuses the key.
  pub fn new(id: &ServerId) -> Option<Self> {
    let nonce = if id.key.is_some() {
      BLOCK.checked_sub(id.id.len())?
    } else {
      NONCE
    };
    let length = u8::try_from(id.id.len() + nonce).ok()?;
    let key = match &id.key {
      None => None,
      Some(key) => {
        let key = UnboundCipherKey::new(&AES_128, key).ok()?;
        Some(Arc::new(EncryptingKey::ecb(key).ok()?))
      }
    };
    Some(Self {
      first: (id.rotation << 5) | (length & 0b1_1111),
      server: id.id.clone(),
      nonce,
      key,
    })
  }

  fn make(&self, nonce: &[u8]) -> Vec<u8> {
    let mut rest = self.server.clone();
    rest.extend_from_slice(nonce);
    if let Some(key) = &self.key {
      // It only fails for what isn't one block. An id that nobody can read still works here.
      let _ = key.encrypt(&mut rest);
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
    ConnectionId::new(&self.make(&nonce))
  }

  fn cid_len(&self) -> usize {
    1 + self.server.len() + self.nonce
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
    let key = key.map(|key| hex(key).try_into().expect("16 bytes"));
    Ids::new(&ServerId {
      id: hex(id),
      key,
      rotation,
    })
    .expect("a good key")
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
  fn ids_name_the_server_and_differ() {
    let mut ids = ids("0a0b", None, 1);
    let (one, other) = (ids.generate_cid(), ids.generate_cid());
    assert_ne!(one, other);
    assert_eq!((one.len(), ids.cid_len()), (11, 11));
    assert_eq!(one.get(..3), Some(&[0b0010_1010, 10, 11][..]));
  }
}
