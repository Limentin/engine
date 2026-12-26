//! The properties of MQTT 5.0 (section 2.2.2).

use bytes::{BufMut, BytesMut};

use crate::bytes::{Reader, put_length};
use crate::packets::Bad;

pub const TOPIC_ALIAS: u8 = 0x23;
pub const TOPIC_ALIAS_MAXIMUM: u8 = 0x22;
pub const MAXIMUM_PACKET_SIZE: u8 = 0x27;
pub const SERVER_KEEP_ALIVE: u8 = 0x13;
pub const AUTHENTICATION_METHOD: u8 = 0x15;
/// The only one that may come more than once.
const USER_PROPERTY: u8 = 0x26;

pub const OF_CONNECT: &[u8] = &[
  0x11,
  0x21,
  MAXIMUM_PACKET_SIZE,
  TOPIC_ALIAS_MAXIMUM,
  0x19,
  0x17,
  USER_PROPERTY,
  AUTHENTICATION_METHOD,
  0x16,
];
pub const OF_WILL: &[u8] = &[0x18, 0x01, 0x02, 0x03, 0x08, 0x09, USER_PROPERTY];
/// Of what a client publishes. Only a broker writes `0x0b`, which subscription it is for.
pub const OF_PUBLISH: &[u8] = &[0x01, 0x02, TOPIC_ALIAS, 0x08, 0x09, USER_PROPERTY, 0x03];
pub const OF_SUBSCRIBE: &[u8] = &[0x0b, USER_PROPERTY];
pub const OF_CONNACK: &[u8] = &[
  0x11,
  0x21,
  0x24,
  0x25,
  MAXIMUM_PACKET_SIZE,
  0x12,
  TOPIC_ALIAS_MAXIMUM,
  0x1f,
  USER_PROPERTY,
  0x28,
  0x29,
  0x2a,
  SERVER_KEEP_ALIVE,
  0x1a,
  0x1c,
  AUTHENTICATION_METHOD,
  0x16,
];

/// The properties of one packet, all of them checked.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Properties<'a>(&'a [u8]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Value {
  Number(u32),
  /// A text, bytes or a pair of texts. Nobody here needs to know what it says.
  Other,
}

fn read_one(reader: &mut Reader<'_>) -> Result<(u8, Value), Bad> {
  let number = reader.byte()?;
  let value = match number {
    0x01 | 0x17 | 0x19 | 0x24 | 0x25 | 0x28 | 0x29 | 0x2a => match reader.byte()? {
      value @ (0 | 1) => Value::Number(value.into()),
      _ => return Err(Bad::protocol("a property has to be 0 or 1")),
    },
    0x13 | 0x21 | TOPIC_ALIAS_MAXIMUM | TOPIC_ALIAS => Value::Number(reader.short()?.into()),
    0x02 | 0x11 | 0x18 | MAXIMUM_PACKET_SIZE => Value::Number(reader.long()?),
    0x0b => Value::Number(u32::try_from(reader.length()?).unwrap_or(0)),
    0x09 | 0x16 => {
      reader.binary()?;
      Value::Other
    }
    0x03 | 0x08 | 0x12 | AUTHENTICATION_METHOD | 0x1a | 0x1c | 0x1f => {
      reader.text()?;
      Value::Other
    }
    USER_PROPERTY => {
      reader.text()?;
      reader.text()?;
      Value::Other
    }
    _ => return Err(Bad::malformed("a property doesn't exist")),
  };
  let may_not_be_zero = matches!(number, 0x0b | 0x21 | TOPIC_ALIAS | MAXIMUM_PACKET_SIZE);
  if may_not_be_zero && value == Value::Number(0) {
    return Err(Bad::protocol("a property can't be 0"));
  }
  Ok((number, value))
}

impl<'a> Properties<'a> {
  /// Their length, and as many bytes. Only those that `allowed` names, and each one once.
  pub fn read(reader: &mut Reader<'a>, allowed: &[u8]) -> Result<Self, Bad> {
    let length = reader.length()?;
    let bytes = reader.take(length)?;
    let mut left = Reader(bytes);
    let mut seen = 0_u64;
    while !left.is_empty() {
      let (number, _) = read_one(&mut left)?;
      if !allowed.contains(&number) {
        return Err(Bad::protocol("a property isn't for this packet"));
      }
      let bit = 1_u64 << (number & 0x3f);
      if seen & bit != 0 && number != USER_PROPERTY {
        return Err(Bad::protocol("a property comes twice"));
      }
      seen |= bit;
    }
    Ok(Self(bytes))
  }

  /// Those that were read before.
  pub fn known(bytes: &'a [u8]) -> Self {
    Self(bytes)
  }

  fn each(self) -> impl Iterator<Item = (u8, Value, &'a [u8])> {
    let mut left = Reader(self.0);
    std::iter::from_fn(move || {
      let before = left.0;
      let (number, value) = read_one(&mut left).ok()?;
      let bytes = before.get(..before.len() - left.0.len())?;
      Some((number, value, bytes))
    })
  }

  pub fn number(self, wanted: u8) -> Option<u32> {
    self.each().find_map(|(number, value, _)| match value {
      Value::Number(value) if number == wanted => Some(value),
      _ => None,
    })
  }

  pub fn has(self, wanted: u8) -> bool {
    self.each().any(|(number, ..)| number == wanted)
  }

  /// All bytes, without the length before them.
  pub fn bytes(self) -> &'a [u8] {
    self.0
  }

  pub fn write(self, to: &mut BytesMut) {
    put_length(to, self.0.len());
    to.put_slice(self.0);
  }

  /// The same with another value for one that is a number of four bytes.
  pub fn with(self, number: u8, value: u32) -> BytesMut {
    let mut all = BytesMut::with_capacity(self.0.len() + 5);
    for (other, _, bytes) in self.each() {
      if other != number {
        all.put_slice(bytes);
      }
    }
    all.put_u8(number);
    all.put_u32(value);
    all
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn read(bytes: &[u8]) -> Result<Properties<'_>, Bad> {
    Properties::read(&mut Reader(bytes), OF_CONNECT)
  }

  #[test]
  fn finds_values_and_replaces_them() {
    let all = b"\x0d\x22\0\x07\x26\0\x01a\0\x01b\x21\0\x05";
    let read = read(all).expect("good properties");
    assert_eq!(read.number(TOPIC_ALIAS_MAXIMUM), Some(7));
    assert_eq!(read.number(MAXIMUM_PACKET_SIZE), None);
    assert!(read.has(0x26));
    let changed = read.with(MAXIMUM_PACKET_SIZE, 9);
    let changed = Properties::known(&changed);
    assert_eq!(changed.number(MAXIMUM_PACKET_SIZE), Some(9));
    assert_eq!(changed.number(0x21), Some(5));
    let again = changed.with(MAXIMUM_PACKET_SIZE, 10);
    assert_eq!(again.len(), changed.bytes().len());
  }

  #[test]
  fn refuses_what_has_no_clear_meaning() {
    for (bad, why) in [
      (&b"\x06\x22\0\x07\x22\0\x07"[..], "twice"),
      (b"\x03\x21\0\0", "can't be 0"),
      (b"\x02\x17\x02", "0 or 1"),
      (b"\x03\x23\0\x01", "isn't for this packet"),
      (b"\x01\x7f", "doesn't exist"),
      (b"\x02\x22\0", "too early"),
      (b"\x05\x22\0\x07", "too early"),
    ] {
      let error = read(bad).expect_err(why);
      assert!(error.why.contains(why), "{bad:?}: {}", error.why);
    }
  }
}
