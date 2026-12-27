//! Frames, the pieces that everything on a connection is cut into (RFC 9113, section 4).

pub const HEAD: usize = 9;
/// The longest one that anybody may send us, and that everybody takes.
pub const LARGEST: usize = 16 * 1024;

pub const DATA: u8 = 0;
pub const HEADERS: u8 = 1;
pub const PRIORITY: u8 = 2;
pub const RESET: u8 = 3;
pub const SETTINGS: u8 = 4;
pub const PUSH: u8 = 5;
pub const PING: u8 = 6;
pub const GOODBYE: u8 = 7;
pub const WINDOW: u8 = 8;
pub const CONTINUATION: u8 = 9;

/// The last frame of a message. For settings and pings: the answer to one.
pub const LAST: u8 = 1;
/// The head is whole.
pub const WHOLE_HEAD: u8 = 4;
pub const PADDED: u8 = 8;
pub const WITH_PRIORITY: u8 = 32;

/// Why something ends (RFC 9113, section 7).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Code {
  Nothing = 0,
  Protocol = 1,
  Internal = 2,
  FlowControl = 3,
  StreamClosed = 5,
  FrameSize = 6,
  Refused = 7,
  Compression = 9,
  Calm = 11,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Frame<'a> {
  pub kind: u8,
  pub flags: u8,
  pub stream: u32,
  pub payload: &'a [u8],
}

impl<'a> Frame<'a> {
  /// The first frame in `bytes`, if all of it is there.
  pub fn read(bytes: &'a [u8]) -> Result<Option<Self>, Code> {
    let Some((head, rest)) = bytes.split_first_chunk::<HEAD>() else {
      return Ok(None);
    };
    let [a, b, c, kind, flags, s1, s2, s3, s4] = *head;
    let length = u32::from_be_bytes([0, a, b, c]) as usize;
    if length > LARGEST {
      return Err(Code::FrameSize);
    }
    Ok(rest.get(..length).map(|payload| Self {
      kind,
      flags,
      stream: u32::from_be_bytes([s1, s2, s3, s4]) & 0x7fff_ffff,
      payload,
    }))
  }

  pub fn has(&self, flag: u8) -> bool {
    self.flags & flag != 0
  }

  /// What is in it, without what only hides how long it is.
  pub fn content(&self) -> Result<&'a [u8], Code> {
    if !self.has(PADDED) {
      return Ok(self.payload);
    }
    let (padding, rest) = self.payload.split_first().ok_or(Code::FrameSize)?;
    let length = rest.len().checked_sub(usize::from(*padding));
    length
      .and_then(|length| rest.get(..length))
      .ok_or(Code::Protocol)
  }
}

/// The head of a frame. `length` is at most `LARGEST`.
pub fn head(kind: u8, flags: u8, stream: u32, length: usize) -> [u8; HEAD] {
  let [_, a, b, c] = u32::try_from(length).unwrap_or(0).to_be_bytes();
  let [s1, s2, s3, s4] = stream.to_be_bytes();
  [a, b, c, kind, flags, s1, s2, s3, s4]
}

pub fn number(bytes: &[u8]) -> Option<u32> {
  bytes
    .first_chunk::<4>()
    .map(|bytes| u32::from_be_bytes(*bytes))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn reads_what_it_writes() {
    let mut bytes = head(DATA, LAST, 7, 3).to_vec();
    bytes.extend_from_slice(b"abc");
    for cut in 0..bytes.len() {
      assert_eq!(Frame::read(bytes.get(..cut).expect("a part")), Ok(None));
    }
    let frame = Frame::read(&bytes).expect("a frame").expect("all of it");
    assert_eq!((frame.kind, frame.stream), (DATA, 7));
    assert!(frame.has(LAST) && !frame.has(PADDED));
    assert_eq!(frame.content(), Ok(&b"abc"[..]));
  }

  #[test]
  fn refuses_a_frame_that_is_too_long() {
    assert_eq!(Frame::read(&head(DATA, 0, 1, LARGEST)), Ok(None));
    let longer = head(DATA, 0, 1, LARGEST + 1);
    assert_eq!(Frame::read(&longer), Err(Code::FrameSize));
  }

  #[test]
  fn takes_the_padding_away() {
    let content = |payload| {
      let frame = Frame {
        kind: DATA,
        flags: PADDED,
        stream: 1,
        payload,
      };
      frame.content()
    };
    assert_eq!(content(b"\x02abc\0\0"), Ok(&b"abc"[..]));
    assert_eq!(content(b"\x03\0\0\0"), Ok(&b""[..]));
    assert_eq!(content(b"\x04\0\0\0"), Err(Code::Protocol));
    assert_eq!(content(b""), Err(Code::FrameSize));
  }
}
