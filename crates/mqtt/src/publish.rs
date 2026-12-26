//! The part of a message that says where it goes (section 3.3.2). The rest is none of our business.

use crate::Version;
use crate::bytes::{Reader, read_length};
use crate::packets::Bad;
use crate::properties::{OF_PUBLISH, Properties, TOPIC_ALIAS};
use crate::topics::is_topic;

#[derive(Debug, Eq, PartialEq)]
pub struct Publish<'a> {
  /// Empty: the one that the alias had before.
  pub topic: &'a str,
  pub alias: Option<u16>,
  pub qos: u8,
  /// 0 without a promise to answer.
  pub id: u16,
}

/// How many bytes of a message come before its payload. `None`: it takes more of them to say.
pub fn front(flags: u8, bytes: &[u8], version: Version) -> Result<Option<usize>, Bad> {
  let topic = bytes.first_chunk::<2>();
  let Some(topic) = topic.map(|length| usize::from(u16::from_be_bytes(*length))) else {
    return Ok(None);
  };
  let id = if flags & 0b0110 == 0 { 0 } else { 2 };
  let properties = 2 + topic + id;
  if version == Version::V3 {
    return Ok(Some(properties));
  }
  let Some(rest) = bytes.get(properties..) else {
    return Ok(None);
  };
  let length = read_length(rest)?;
  Ok(length.map(|(length, size)| properties + size + length))
}

impl<'a> Publish<'a> {
  /// `bytes` is all that comes before the payload.
  pub fn read(flags: u8, bytes: &'a [u8], version: Version) -> Result<Self, Bad> {
    let mut reader = Reader(bytes);
    let topic = reader.text()?;
    let qos = (flags >> 1) & 3;
    if qos == 3 || (qos == 0 && flags & 8 != 0) {
      return Err(Bad::malformed("flags that can't be together"));
    }
    let id = if qos == 0 { 0 } else { reader.short()? };
    if qos > 0 && id == 0 {
      return Err(Bad::protocol("a message has the number 0"));
    }
    let alias = match version {
      Version::V3 => None,
      Version::V5 => {
        let properties = Properties::read(&mut reader, OF_PUBLISH)?;
        let alias = properties.number(TOPIC_ALIAS);
        alias.and_then(|alias| u16::try_from(alias).ok())
      }
    };
    reader.end()?;
    let has_topic = is_topic(topic) || (topic.is_empty() && alias.is_some());
    if !has_topic {
      return Err(Bad {
        code: 0x90,
        why: "a message for something that isn't a topic",
      });
    }
    Ok(Self {
      topic,
      alias,
      qos,
      id,
    })
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  const OLD: &[u8] = b"\0\x03a/b\0\x07";
  const NEW: &[u8] = b"\0\x03a/b\0\x07\x03\x23\0\x05";

  #[test]
  fn finds_the_payload_as_soon_as_it_can() {
    for (bytes, version) in [(OLD, Version::V3), (NEW, Version::V5)] {
      let long = [bytes, b"payload"].concat();
      let size = Some(bytes.len());
      assert_eq!(front(2, &long, version), Ok(size));
      assert_eq!(front(2, b"\0", version), Ok(None));
    }
    assert_eq!(front(2, b"\0\x03a/b\0\x07", Version::V5), Ok(None));
    assert_eq!(front(0, OLD, Version::V3), Ok(Some(5)));
  }

  #[test]
  fn reads_the_topic_the_alias_and_the_number() {
    let publish = Publish::read(0b0010, NEW, Version::V5).expect("a good message");
    let expected = Publish {
      topic: "a/b",
      alias: Some(5),
      qos: 1,
      id: 7,
    };
    assert_eq!(publish, expected);
    let empty = Publish::read(0, b"\0\0\x03\x23\0\x05", Version::V5);
    assert_eq!(empty.map(|empty| empty.topic), Ok(""));
  }

  #[test]
  fn refuses_what_has_no_clear_meaning() {
    for (flags, bytes, version) in [
      (0b0110, OLD, Version::V3),
      (0b1000, &b"\0\x01a"[..], Version::V3),
      (0b0010, b"\0\x01a\0\0", Version::V3),
      (0, b"\0\0", Version::V3),
      (0, b"\0\0\0", Version::V5),
      (0, b"\0\x01#", Version::V3),
      (0, b"\0\x03a/+", Version::V3),
      (0, b"\0\x01\0", Version::V3),
      (0, b"\0\x01a\x02\x0b\x01", Version::V5),
    ] {
      let read = Publish::read(flags, bytes, version);
      assert!(read.is_err(), "{flags:04b} {bytes:?}");
    }
  }
}
