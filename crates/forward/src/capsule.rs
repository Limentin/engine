//! Datagrams inside of HTTP (RFC 9297 and RFC 9298).

use bytes::{Buf, Bytes, BytesMut};

/// The type of a capsule with a datagram.
const DATAGRAM: u64 = 0;
/// The most that a UDP packet can carry.
const LONGEST: usize = 65_527;
/// With the number in front that says what kind of datagram it is.
const LONGEST_CAPSULE: u64 = LONGEST as u64 + 8;

#[derive(Debug, Eq, PartialEq)]
pub struct TooLong;

fn take_number(bytes: &mut &[u8]) -> Option<u64> {
  let first = *bytes.first()?;
  let length = 1_usize << (first >> 6);
  let (number, rest) = bytes.split_at_checked(length)?;
  let start = u64::from(first & 0x3f);
  let number = number
    .iter()
    .skip(1)
    .fold(start, |sum, byte| (sum << 8) | u64::from(*byte));
  *bytes = rest;
  Some(number)
}

/// Only for lengths of datagrams.
fn put_number(out: &mut BytesMut, number: usize) {
  let number = u32::try_from(number).unwrap_or(0) & 0x3fff_ffff;
  let [a, b, c, d] = number.to_be_bytes();
  match number {
    0..64 => out.extend_from_slice(&[d]),
    64..16_384 => out.extend_from_slice(&[0x40 | c, d]),
    _ => out.extend_from_slice(&[0x80 | a, b, c, d]),
  }
}

/// What is in a datagram of a UDP tunnel. `None` for kinds that nobody agreed on.
#[must_use]
pub fn read_payload(datagram: &Bytes) -> Option<Bytes> {
  let mut rest = datagram.as_ref();
  let kind = take_number(&mut rest)?;
  let start = datagram.len() - rest.len();
  (kind == 0 && rest.len() <= LONGEST).then(|| datagram.slice(start..))
}

/// The other way round.
pub fn put_payload(out: &mut BytesMut, payload: &[u8]) {
  out.extend_from_slice(&[0]);
  out.extend_from_slice(payload);
}

/// The same as a capsule, for ways without datagrams of their own.
pub fn wrap(out: &mut BytesMut, payload: &[u8]) {
  out.extend_from_slice(&[0]);
  put_number(out, payload.len() + 1);
  put_payload(out, payload);
}

/// Finds the datagrams in the bytes that a client sends, however they are cut.
#[derive(Default)]
pub struct Capsules {
  bytes: BytesMut,
  /// Of a capsule that nobody here knows.
  skip: u64,
}

impl Capsules {
  pub fn push(&mut self, bytes: &[u8]) {
    self.bytes.extend_from_slice(bytes);
  }

  /// The payload of the next datagram, or `None` until there is more.
  ///
  /// # Errors
  /// When one is longer than UDP can carry. Then the tunnel has to end.
  pub fn take(&mut self) -> Result<Option<Bytes>, TooLong> {
    loop {
      let here = usize::try_from(self.skip).unwrap_or(usize::MAX);
      let here = here.min(self.bytes.len());
      self.bytes.advance(here);
      self.skip -= here as u64;
      if self.skip > 0 {
        return Ok(None);
      }
      let mut rest = self.bytes.as_ref();
      let Some((kind, length)) = take_number(&mut rest).zip(take_number(&mut rest)) else {
        return Ok(None);
      };
      let head = self.bytes.len() - rest.len();
      if kind != DATAGRAM {
        self.bytes.advance(head);
        self.skip = length;
        continue;
      }
      if length > LONGEST_CAPSULE {
        return Err(TooLong);
      }
      let length = usize::try_from(length).map_err(|_| TooLong)?;
      if rest.len() < length {
        return Ok(None);
      }
      self.bytes.advance(head);
      if let Some(payload) = read_payload(&self.bytes.split_to(length).freeze()) {
        return Ok(Some(payload));
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn all(bytes: &[u8], size: usize) -> Result<Vec<Vec<u8>>, TooLong> {
    let mut capsules = Capsules::default();
    let mut found = Vec::new();
    for piece in bytes.chunks(size) {
      capsules.push(piece);
      while let Some(payload) = capsules.take()? {
        found.push(payload.to_vec());
      }
    }
    Ok(found)
  }

  #[test]
  fn finds_every_datagram_however_the_bytes_are_cut() {
    let payloads = [
      vec![],
      vec![1],
      vec![2; 62],
      vec![3; 63],
      vec![4; 1200],
      vec![5; 20_000],
    ];
    let mut bytes = BytesMut::new();
    for payload in &payloads {
      wrap(&mut bytes, payload);
      // One that nobody knows, and a datagram of a kind that nobody agreed on.
      bytes.extend_from_slice(&[0x40, 0x99, 3, 0, 0, 0]);
      bytes.extend_from_slice(&[0, 2, 2, 9]);
    }
    for size in [1, 2, 7, 1000, bytes.len()] {
      assert_eq!(all(&bytes, size).as_deref(), Ok(&payloads[..]), "{size}");
    }
  }

  #[test]
  fn refuses_a_datagram_that_udp_can_not_carry() {
    assert_eq!(all(&[0, 0x80, 1, 0, 0], 9), Err(TooLong));
    let mut largest = BytesMut::new();
    wrap(&mut largest, &vec![7; LONGEST]);
    assert_eq!(all(&largest, 999).map(|all| all.len()), Ok(1));
    let mut larger = BytesMut::new();
    wrap(&mut larger, &vec![7; LONGEST + 1]);
    assert_eq!(all(&larger, 999).map(|all| all.len()), Ok(0));
  }

  #[test]
  fn a_long_unknown_capsule_takes_no_memory() {
    let mut capsules = Capsules::default();
    capsules.push(&[0x3f, 0xc0, 0, 0, 1, 0, 0, 0, 0]);
    for _ in 0..100 {
      assert_eq!(capsules.take(), Ok(None));
      capsules.push(&[0; 1000]);
    }
    assert_eq!(capsules.take(), Ok(None));
    assert!(capsules.bytes.is_empty());
  }

  #[test]
  fn an_empty_datagram_has_no_payload() {
    assert_eq!(read_payload(&Bytes::new()), None);
    assert_eq!(read_payload(&Bytes::from_static(&[0x40])), None);
    assert_eq!(read_payload(&Bytes::from_static(&[0])), Some(Bytes::new()));
  }
}
