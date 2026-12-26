//! Looks at the start of each stream, to find those that belong to a session and what the other end
//! says about itself. Everything else goes to the HTTP/3 library with every byte it had.

use bytes::{Buf, Bytes, BytesMut};
use quinn::RecvStream;

use crate::session::{BOTH_WAYS, MOST_SESSIONS, ONE_WAY, Settings};
use crate::varint;

const CONTROL: u64 = 0x00;
const FRAME_OF_SETTINGS: u64 = 0x04;
/// What we say about sessions in the words of drafts 2 to 6 and 7 to 12. The newest ones need a part
/// of QUIC that our library doesn't have yet: a reset after which some bytes still arrive.
pub const SETTINGS: [(u64, u64); 2] = [(0x2b60_3742, 1), (0xc671_706a, MOST_SESSIONS as u64)];
/// Far more than the settings of anybody need, in bytes.
const LARGEST_SETTINGS: usize = 4096;

/// The first number of a stream that belongs to a session, or of a frame or stream of HTTP/3.
#[derive(Debug, Eq, PartialEq)]
pub enum Start {
  Session(u64),
  Http(Option<Settings>),
}

/// A stream whose start was read.
pub struct Seen {
  pub start: Start,
  /// What was read of it, without the start of a stream in a session.
  pub first: Bytes,
  pub stream: RecvStream,
}

impl Seen {
  pub fn unread(stream: RecvStream) -> Self {
    Self {
      start: Start::Http(None),
      first: Bytes::new(),
      stream,
    }
  }
}

pub async fn look(mut stream: RecvStream, both_ways: bool) -> Seen {
  let mut bytes = BytesMut::new();
  loop {
    let mut rest = bytes.as_ref();
    if let Some(start) = read(&mut rest, both_ways, bytes.len()) {
      let used = bytes.len() - rest.len();
      let mut first = bytes.freeze();
      if matches!(start, Start::Session(_)) {
        first.advance(used);
      }
      return Seen {
        start,
        first,
        stream,
      };
    }
    // An error comes again when the library reads.
    match stream.read_chunk(LARGEST_SETTINGS, true).await {
      Ok(Some(piece)) => bytes.extend_from_slice(&piece.bytes),
      _ => {
        return Seen {
          start: Start::Http(None),
          first: bytes.freeze(),
          stream,
        };
      }
    }
  }
}

/// `None`: there has to be more.
fn read(rest: &mut &[u8], both_ways: bool, length: usize) -> Option<Start> {
  let kind = varint::take(rest)?;
  if kind == (if both_ways { BOTH_WAYS } else { ONE_WAY }) {
    return varint::take(rest).map(Start::Session);
  }
  if both_ways || kind != CONTROL {
    return Some(Start::Http(None));
  }
  // The control stream starts with the settings.
  let settings = read_settings(rest);
  if settings.is_none() && length < LARGEST_SETTINGS {
    return None;
  }
  Some(Start::Http(settings))
}

fn read_settings(rest: &mut &[u8]) -> Option<Settings> {
  if varint::take(rest)? != FRAME_OF_SETTINGS {
    return Some(Settings::default());
  }
  let length = usize::try_from(varint::take(rest)?).ok()?;
  let mut content = rest.get(..length)?;
  let mut settings = Settings::default();
  while let Some((name, value)) = varint::take(&mut content).zip(varint::take(&mut content)) {
    let on = value > 0;
    match name {
      0x08 => settings.extended_connect |= on,
      0x33 | 0x00ff_d277 => settings.datagrams |= on,
      // They changed the number with nearly every draft: 2 to 6, 7 to 12, 13 and 14, then 15.
      0x2b60_3742 | 0xc671_706a | 0x14e9_cd29 | 0x2c7c_f000 => settings.webtransport |= on,
      _ => {}
    }
  }
  Some(settings)
}

/// Adds what the library doesn't know to the start of our own control stream.
pub fn add_settings(written: &[u8], more: &[(u64, u64)]) -> Option<Bytes> {
  let mut rest = written;
  if varint::take(&mut rest)? != CONTROL || varint::take(&mut rest)? != FRAME_OF_SETTINGS {
    return None;
  }
  let length = usize::try_from(varint::take(&mut rest)?).ok()?;
  let (mut known, after) = rest.split_at_checked(length)?;
  let mut content = BytesMut::new();
  let known = std::iter::from_fn(|| varint::take(&mut known).zip(varint::take(&mut known)));
  // None may be there twice.
  let others = known.filter(|(name, _)| more.iter().all(|(new, _)| new != name));
  for (name, value) in others.chain(more.iter().copied()) {
    varint::put(&mut content, name);
    varint::put(&mut content, value);
  }
  let mut all = BytesMut::new();
  varint::put(&mut all, CONTROL);
  varint::put(&mut all, FRAME_OF_SETTINGS);
  varint::put(&mut all, u64::try_from(content.len()).ok()?);
  all.extend_from_slice(&content);
  all.extend_from_slice(after);
  Some(all.freeze())
}

#[cfg(test)]
mod tests {
  use super::*;

  fn start(bytes: &[u8], both_ways: bool) -> Option<Start> {
    read(&mut &bytes[..], both_ways, bytes.len())
  }

  #[test]
  fn tells_streams_of_a_session_from_requests() {
    assert_eq!(start(&[0x40, 0x41, 8, 1], true), Some(Start::Session(8)));
    assert_eq!(start(&[0x40, 0x54, 4], false), Some(Start::Session(4)));
    // The head of a request, and the other kind of stream.
    assert_eq!(start(&[0x01, 9], true), Some(Start::Http(None)));
    assert_eq!(start(&[0x40, 0x54, 4], true), Some(Start::Http(None)));
    for cut in [&[][..], &[0x40], &[0x40, 0x41], &[0x40, 0x41, 0x80, 0]] {
      assert_eq!(start(cut, true), None, "{cut:?}");
    }
  }

  #[test]
  fn reads_and_adds_settings() {
    let ours = [0, 4, 4, 0x08, 1, 0x33, 1];
    let known = Settings {
      extended_connect: true,
      datagrams: true,
      webtransport: false,
    };
    assert_eq!(start(&ours, false), Some(Start::Http(Some(known))));
    let more = add_settings(&ours, &SETTINGS).expect("a control stream");
    let both = Settings {
      webtransport: true,
      ..known
    };
    assert_eq!(start(&more, false), Some(Start::Http(Some(both))));
    assert_eq!(start(&more[..more.len() - 1], false), None);
    assert_eq!(
      add_settings(&[2], &SETTINGS),
      None,
      "not the control stream"
    );
  }

  #[test]
  fn endless_settings_are_left_to_the_library() {
    let mut endless = vec![0, 4, 0xbf, 0xff, 0xff, 0xff];
    assert_eq!(start(&endless, false), None);
    endless.resize(LARGEST_SETTINGS, 1);
    assert_eq!(start(&endless, false), Some(Start::Http(None)));
  }
}
