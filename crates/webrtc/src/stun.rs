//! The connection checks of a call (STUN, RFC 8489, as ICE uses it in RFC 8445).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use aws_lc_rs::hmac;

const HEAD: usize = 20;
const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
const USERNAME: u16 = 0x0006;
const PRIORITY: u16 = 0x0024;
const MESSAGE_INTEGRITY: u16 = 0x0008;
const FINGERPRINT: u16 = 0x8028;
/// The head of an attribute, and the signature in the one above.
const ATTRIBUTE: usize = 4;
const SIGNATURE: usize = 20;

/// The number of one check. Its answer has the same.
pub type Id = [u8; 12];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
  Request,
  Answer,
  Other,
}

/// One end of a call. It stays the same when something between it and us, such as a home router,
/// changes the address that we see.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Sender(Vec<u8>);

/// A message whose borders are right.
#[derive(Clone, Copy, Debug)]
pub struct Message<'a> {
  pub kind: Kind,
  /// The same as a number, for those that only relays know.
  pub code: u16,
  pub id: Id,
  bytes: &'a [u8],
}

fn number(bytes: &[u8], place: usize) -> Option<u16> {
  let bytes = bytes.get(place..)?.first_chunk::<2>()?;
  Some(u16::from_be_bytes(*bytes))
}

impl<'a> Message<'a> {
  pub fn read(bytes: &'a [u8]) -> Option<Self> {
    let length = usize::from(number(bytes, 2)?);
    let is_whole = bytes.len() == HEAD + length && length.is_multiple_of(4);
    if !is_whole || bytes.get(4..8)? != COOKIE {
      return None;
    }
    let code = number(bytes, 0)?;
    let kind = match code {
      0x0001 => Kind::Request,
      0x0101 => Kind::Answer,
      code if code < 0x4000 => Kind::Other,
      _ => return None,
    };
    let id = *bytes.get(8..)?.first_chunk()?;
    Some(Self {
      kind,
      code,
      id,
      bytes,
    })
  }

  /// Where an attribute starts, and what is in it.
  fn find(&self, wanted: u16) -> Option<(usize, &'a [u8])> {
    let mut place = HEAD;
    loop {
      let kind = number(self.bytes, place)?;
      let length = usize::from(number(self.bytes, place + 2)?);
      let start = place + ATTRIBUTE;
      if kind == wanted {
        return Some((place, self.bytes.get(start..start + length)?));
      }
      // Nothing after the signature is signed, except for the checksum.
      if kind == MESSAGE_INTEGRITY {
        return None;
      }
      place = start + length.next_multiple_of(4);
    }
  }

  /// What is in an attribute.
  pub fn value(&self, wanted: u16) -> Option<&'a [u8]> {
    self.find(wanted).map(|(_, value)| value)
  }

  /// An address that is hidden from programs that would change it.
  pub fn address(&self, wanted: u16) -> Option<SocketAddr> {
    let (head, ip) = self.value(wanted)?.split_first_chunk::<4>()?;
    let [_, family, p1, p0] = *head;
    let port = u16::from_be_bytes([p1, p0]) ^ 0x2112;
    let ip = match family {
      1 => {
        let ip = Ipv4Addr::from(*ip.as_array::<4>()?);
        IpAddr::V4(Ipv4Addr::from_bits(
          ip.to_bits() ^ u32::from_be_bytes(COOKIE),
        ))
      }
      2 => {
        let ip = Ipv6Addr::from(*ip.as_array::<16>()?);
        IpAddr::V6(Ipv6Addr::from_bits(ip.to_bits() ^ mask(self.id)))
      }
      _ => return None,
    };
    Some(SocketAddr::new(ip, port))
  }

  /// Whom a check is for and whom it is from.
  pub fn names(&self) -> Option<(&'a str, &'a str)> {
    let (_, name) = self.find(USERNAME)?;
    std::str::from_utf8(name).ok()?.split_once(':')
  }

  /// Which end of the sender it is from. Each of its addresses has another priority.
  pub fn sender(&self) -> Sender {
    let name = self.value(USERNAME).unwrap_or_default();
    let priority = self.value(PRIORITY).unwrap_or_default();
    Sender([name, b" ", priority].concat())
  }

  /// Whether somebody signed it who knows the password.
  pub fn is_signed_with(&self, password: &[u8]) -> bool {
    let check = || {
      let (place, signature) = self.find(MESSAGE_INTEGRITY)?;
      // It was signed before anything came after the signature.
      let length = u16::try_from(place + ATTRIBUTE + SIGNATURE - HEAD).ok()?;
      let signed = [
        self.bytes.get(..2)?,
        &length.to_be_bytes(),
        self.bytes.get(4..place)?,
      ]
      .concat();
      let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, password);
      hmac::verify(&key, &signed, signature).ok()
    };
    check().is_some()
  }
}

/// Hides an IPv6 address.
fn mask(id: Id) -> u128 {
  let (mut mask, bytes) = ([0; 16], COOKIE.into_iter().chain(id));
  for (to, byte) in mask.iter_mut().zip(bytes) {
    *to = byte;
  }
  u128::from_be_bytes(mask)
}

/// A message of our own.
pub struct Writer {
  id: Id,
  bytes: Vec<u8>,
}

impl Writer {
  pub fn new(code: u16, id: Id) -> Self {
    let mut bytes = code.to_be_bytes().to_vec();
    bytes.extend([0, 0]);
    bytes.extend(COOKIE);
    bytes.extend(id);
    Self { id, bytes }
  }

  /// The length counts what comes after the head, and `more` that is about to come.
  fn set_length(&mut self, more: usize) {
    let length = u16::try_from(self.bytes.len() - HEAD + more).unwrap_or(u16::MAX);
    if let Some(place) = self.bytes.get_mut(2..4) {
      place.copy_from_slice(&length.to_be_bytes());
    }
  }

  pub fn add(mut self, kind: u16, value: &[u8]) -> Self {
    let length = u16::try_from(value.len()).unwrap_or(u16::MAX);
    self.bytes.extend(kind.to_be_bytes());
    self.bytes.extend(length.to_be_bytes());
    self.bytes.extend(value);
    self.bytes.resize(self.bytes.len().next_multiple_of(4), 0);
    self.set_length(0);
    self
  }

  pub fn add_address(self, kind: u16, address: SocketAddr) -> Self {
    let port = (address.port() ^ 0x2112).to_be_bytes();
    let mut value = vec![0, if address.is_ipv4() { 1 } else { 2 }];
    value.extend(port);
    match address.ip() {
      IpAddr::V4(ip) => value.extend((ip.to_bits() ^ u32::from_be_bytes(COOKIE)).to_be_bytes()),
      IpAddr::V6(ip) => value.extend((ip.to_bits() ^ mask(self.id)).to_be_bytes()),
    }
    self.add(kind, &value)
  }

  pub fn sign(mut self, key: &[u8]) -> Self {
    self.set_length(ATTRIBUTE + SIGNATURE);
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    let signature = hmac::sign(&key, &self.bytes);
    self.add(MESSAGE_INTEGRITY, signature.as_ref())
  }

  /// With the checksum that tells it apart from anything else.
  pub fn finish(mut self) -> Vec<u8> {
    self.set_length(ATTRIBUTE + 4);
    let checksum = crc32(&self.bytes) ^ 0x5354_554e;
    self.add(FINGERPRINT, &checksum.to_be_bytes()).bytes
  }
}

fn crc32(bytes: &[u8]) -> u32 {
  let shift = |sum: u32, _| (sum >> 1) ^ (0xedb8_8320 * (sum & 1));
  let add = |sum: u32, byte: &u8| (0..8).fold(sum ^ u32::from(*byte), shift);
  !bytes.iter().fold(u32::MAX, add)
}

#[cfg(test)]
pub mod tests {
  use super::*;

  /// Made with the Python library aioice.
  pub const PASSWORD: &str = "a-password-of-22-chars";
  const REQUEST: &str = "000100442112a4420102030405060708090a0b0c00060009737276313a636c69320000\
                         00002400046e7e1eff802a0008932ff9b151263b3600080014426add3989faeb638b54\
                         c813bd3cfc573674aa95802800047bcf8862";
  const ANSWER: &str = "0101002c2112a4420102030405060708090a0b0c002000080001a147e112a643000800\
                        14b2f69feae3aec4e042604bd6e90cc6820cd17f2780280004891a8f2f";

  /// To 2001:db8:1234:5678:11:2233:4455:6677, port 32853. Nobody signed it.
  const LONG: &str = "010100182112a4420102030405060708090a0b0c002000140002a1470113a9fa1336557c051\
                      7253b4d5f6d7b";

  fn bytes(hex: &str) -> Vec<u8> {
    let digit = |digit: u8| char::from(digit).to_digit(16).expect("a digit");
    let pairs = hex.as_bytes().chunks(2);
    let byte = |pair: &[u8]| u8::try_from(digit(pair[0]) * 16 + digit(pair[1])).expect("small");
    pairs.map(byte).collect()
  }

  pub fn request() -> Vec<u8> {
    bytes(REQUEST)
  }

  pub fn answer() -> Vec<u8> {
    bytes(ANSWER)
  }

  #[test]
  fn reads_the_checks_of_another_program() {
    let bytes = request();
    let message = Message::read(&bytes).expect("a message");
    assert_eq!(message.kind, Kind::Request);
    assert_eq!(message.id, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    assert_eq!(message.names(), Some(("srv1", "cli2")));
    assert!(message.is_signed_with(PASSWORD.as_bytes()));
    assert!(!message.is_signed_with(b"another password"));
    let bytes = answer();
    let message = Message::read(&bytes).expect("a message");
    assert_eq!((message.kind, message.names()), (Kind::Answer, None));
    assert!(message.is_signed_with(PASSWORD.as_bytes()));
  }

  #[test]
  fn writes_what_another_program_writes() {
    const MAPPED: u16 = 0x0020;
    let long = bytes(LONG);
    for (theirs, address) in [
      (&answer(), "192.0.2.1:32853"),
      (&long, "[2001:db8:1234:5678:11:2233:4455:6677]:32853"),
    ] {
      let message = Message::read(theirs).expect("a message");
      let address = address.parse().expect("an address");
      assert_eq!(message.address(MAPPED), Some(address));
      let ours = Writer::new(message.code, message.id).add_address(MAPPED, address);
      if message.value(MESSAGE_INTEGRITY).is_some() {
        assert_eq!(ours.sign(PASSWORD.as_bytes()).finish(), *theirs);
      } else {
        assert_eq!(ours.bytes, *theirs);
      }
    }
  }

  #[test]
  fn a_changed_check_has_no_signature() {
    let good = request();
    for place in 0..60 {
      let mut bytes = good.clone();
      bytes[place] ^= 1;
      let signed = Message::read(&bytes).is_some_and(|one| one.is_signed_with(PASSWORD.as_bytes()));
      assert!(!signed, "byte {place}");
    }
  }

  #[test]
  fn cut_and_wrong_messages_are_no_messages() {
    let good = request();
    for length in 0..good.len() {
      assert!(Message::read(&good[..length]).is_none(), "{length} bytes");
    }
    // The length of a name reaches over the end.
    let mut bytes = good;
    bytes[22] = 0xff;
    let message = Message::read(&bytes).expect("the head is right");
    assert_eq!(message.names(), None);
    assert!(!message.is_signed_with(PASSWORD.as_bytes()));
  }
}
