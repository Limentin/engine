//! The pieces that packets are made of.

use bytes::{BufMut, BytesMut};

use crate::packets::Bad;

/// The largest number that a length can have.
pub const MOST: usize = 268_435_455;

/// Reads from the front of a packet, and refuses what is cut or could be read in two ways.
pub struct Reader<'a>(pub &'a [u8]);

/// A length has at most four bytes, seven bits in each. `None`: there has to be more.
pub fn read_length(bytes: &[u8]) -> Result<Option<(usize, usize)>, Bad> {
  let mut length = 0;
  for (index, byte) in bytes.iter().take(4).enumerate() {
    length |= usize::from(byte & 0x7f) << (7 * index);
    if byte & 0x80 == 0 {
      // Zeros at the end say nothing, and hide the length from those who don't expect them.
      if *byte == 0 && index > 0 {
        return Err(Bad::malformed("a length is longer than it needs to be"));
      }
      return Ok(Some((length, index + 1)));
    }
  }
  if bytes.len() < 4 {
    Ok(None)
  } else {
    Err(Bad::malformed("a length has more than four bytes"))
  }
}

impl<'a> Reader<'a> {
  pub fn take(&mut self, count: usize) -> Result<&'a [u8], Bad> {
    let (taken, rest) = self
      .0
      .split_at_checked(count)
      .ok_or(Bad::malformed("a packet ends too early"))?;
    self.0 = rest;
    Ok(taken)
  }

  pub fn byte(&mut self) -> Result<u8, Bad> {
    let taken = self.take(1)?;
    Ok(taken.iter().fold(0, |_, byte| *byte))
  }

  pub fn short(&mut self) -> Result<u16, Bad> {
    let (high, low) = (self.byte()?, self.byte()?);
    Ok(u16::from_be_bytes([high, low]))
  }

  pub fn long(&mut self) -> Result<u32, Bad> {
    let (high, low) = (self.short()?, self.short()?);
    Ok(u32::from(high) << 16 | u32::from(low))
  }

  pub fn length(&mut self) -> Result<usize, Bad> {
    let read = read_length(self.0)?;
    let (length, size) = read.ok_or(Bad::malformed("a packet ends too early"))?;
    self.take(size)?;
    Ok(length)
  }

  pub fn binary(&mut self) -> Result<&'a [u8], Bad> {
    let length = self.short()?;
    self.take(length.into())
  }

  /// UTF-8 without the character 0 (section 1.5.4).
  pub fn text(&mut self) -> Result<&'a str, Bad> {
    let text = str::from_utf8(self.binary()?);
    let text = text.map_err(|_| Bad::malformed("a text isn't UTF-8"))?;
    if text.contains('\0') {
      return Err(Bad::malformed("a text has the character 0 in it"));
    }
    Ok(text)
  }

  pub fn is_empty(&self) -> bool {
    self.0.is_empty()
  }

  pub fn end(&self) -> Result<(), Bad> {
    if self.is_empty() {
      Ok(())
    } else {
      Err(Bad::malformed("a packet has more in it than it should"))
    }
  }
}

pub fn put_length(to: &mut BytesMut, length: usize) {
  let mut left = length.min(MOST);
  loop {
    let low = u8::try_from(left & 0x7f).unwrap_or(0);
    left >>= 7;
    to.put_u8(if left > 0 { low | 0x80 } else { low });
    if left == 0 {
      return;
    }
  }
}

/// What doesn't fit in the two bytes of a length is cut off. Nothing that was read can be so long.
pub fn put_binary(to: &mut BytesMut, bytes: &[u8]) {
  let length = u16::try_from(bytes.len()).unwrap_or(u16::MAX);
  to.put_u16(length);
  to.put_slice(bytes.get(..length.into()).unwrap_or(bytes));
}

/// A whole packet around its body.
pub fn packet(first: u8, body: &[u8]) -> BytesMut {
  let mut whole = BytesMut::with_capacity(body.len() + 5);
  whole.put_u8(first);
  put_length(&mut whole, body.len());
  whole.put_slice(body);
  whole
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn lengths_survive_a_round_trip() {
    for length in [0, 1, 127, 128, 16_383, 16_384, 2_097_151, 2_097_152, MOST] {
      let mut bytes = BytesMut::new();
      put_length(&mut bytes, length);
      let size = bytes.len();
      assert_eq!(read_length(&bytes), Ok(Some((length, size))));
      let cut = bytes.get(..size - 1).expect("it has at least one byte");
      assert_eq!(read_length(cut), Ok(None));
    }
  }

  #[test]
  fn a_length_can_be_written_in_one_way_only() {
    assert!(read_length(&[0x80, 0]).is_err());
    assert!(read_length(&[0xff, 0xff, 0xff, 0xff]).is_err());
    assert!(read_length(&[0xff, 0xff, 0xff, 0xff, 1]).is_err());
  }

  #[test]
  fn texts_are_utf8_without_zeros() {
    assert_eq!(Reader(b"\0\x02ab").text(), Ok("ab"));
    for bad in [&b"\0\x02a"[..], b"\0\x01\0", b"\0\x02\xc0\x80", b"\0"] {
      assert!(Reader(bad).text().is_err(), "{bad:?}");
    }
  }
}
