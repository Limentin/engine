//! The numbers of QUIC, whose first two bits say how long they are (RFC 9000, section 16).

use bytes::{BufMut, BytesMut};

pub const LARGEST: u64 = (1 << 62) - 1;

/// Takes a number off the front. `None`: not all of it is there yet.
pub fn take(bytes: &mut &[u8]) -> Option<u64> {
  let first = *bytes.first()?;
  let length = 1_usize << (first >> 6);
  let (number, rest) = bytes.split_at_checked(length)?;
  *bytes = rest;
  let start = u64::from(first & 0b0011_1111);
  let more = number.iter().skip(1);
  Some(more.fold(start, |value, byte| (value << 8) | u64::from(*byte)))
}

/// Writes a number in as few bytes as it fits in. Too large ones become the largest.
pub fn put(bytes: &mut BytesMut, value: u64) {
  let value = value.min(LARGEST);
  if let Some(small) = u8::try_from(value).ok().filter(|small| *small < 1 << 6) {
    bytes.put_u8(small);
  } else if let Some(small) = u16::try_from(value).ok().filter(|small| *small < 1 << 14) {
    bytes.put_u16(small | 0b01 << 14);
  } else if let Some(small) = u32::try_from(value).ok().filter(|small| *small < 1 << 30) {
    bytes.put_u32(small | 0b10 << 30);
  } else {
    bytes.put_u64(value | 0b11 << 62);
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn reads_the_examples_of_the_standard() {
    for (bytes, value) in [
      (
        &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c][..],
        151_288_809_941_952_652,
      ),
      (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
      (&[0x7b, 0xbd], 15_293),
      (&[0x25], 37),
      (&[0x40, 0x25], 37),
    ] {
      let mut rest = bytes;
      assert_eq!((take(&mut rest), rest), (Some(value), &[][..]));
      assert_eq!(take(&mut &bytes[..bytes.len() - 1]), None);
    }
  }

  #[test]
  fn what_is_written_comes_back() {
    for value in [0, 63, 64, 16_383, 16_384, 1 << 29, 1 << 30, LARGEST] {
      let mut bytes = BytesMut::new();
      put(&mut bytes, value);
      assert_eq!(take(&mut &bytes[..]), Some(value));
    }
  }
}
