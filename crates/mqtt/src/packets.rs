//! Finds the packets in what arrives.

use std::fmt;
use std::io;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::timeout;

use crate::Connect;
use crate::bytes::read_length;

pub const CONNACK: u8 = 2;
pub const PUBLISH: u8 = 3;
pub const PUBREL: u8 = 6;
pub const SUBSCRIBE: u8 = 8;
pub const SUBACK: u8 = 9;
pub const DISCONNECT: u8 = 14;

/// Of a first message, with a last will and a password in it.
const LARGEST_CONNECT: usize = 64 * 1024;
/// For one side to go on with what it started, or to take what the other one sent.
pub const STALLED: Duration = Duration::from_secs(60);
/// Read at once.
const PIECE: usize = 4096;

/// What is wrong with a packet. The code is the one that MQTT 5.0 has for it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Bad {
  pub code: u8,
  pub why: &'static str,
}

impl Bad {
  pub const VERSION: Self = Self {
    code: 0x84,
    why: "a version of MQTT that isn't 3.1.1 or 5.0",
  };
  pub const TOO_LARGE: Self = Self {
    code: 0x95,
    why: "a message is too large",
  };
  pub const NOT_ALLOWED: Self = Self {
    code: 0x87,
    why: "it may not publish there",
  };

  pub const fn malformed(why: &'static str) -> Self {
    Self { code: 0x81, why }
  }

  pub const fn protocol(why: &'static str) -> Self {
    Self { code: 0x82, why }
  }
}

impl fmt::Display for Bad {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.why)
  }
}

/// Why nothing more can be read.
#[derive(Debug)]
pub enum Trouble {
  Bad(Bad),
  /// The connection broke, or ended inside of a packet.
  Gone,
}

impl From<Bad> for Trouble {
  fn from(bad: Bad) -> Self {
    Self::Bad(bad)
  }
}

impl From<io::Error> for Trouble {
  fn from(_: io::Error) -> Self {
    Self::Gone
  }
}

/// The start of a packet (section 2.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Head {
  pub kind: u8,
  pub flags: u8,
  /// Of the kind, the flags and the length.
  pub size: usize,
  /// Of what comes after it.
  pub length: usize,
}

impl Head {
  /// `None`: there has to be more.
  fn read(bytes: &[u8]) -> Result<Option<Self>, Bad> {
    let Some((first, rest)) = bytes.split_first() else {
      return Ok(None);
    };
    let head = |(length, size)| Self {
      kind: first >> 4,
      flags: first & 0x0f,
      size: size + 1,
      length,
    };
    let head = read_length(rest)?.map(head);
    // Anybody who isn't a broker or a device is found out here.
    let flags = match first >> 4 {
      PUBLISH => first & 0x0f,
      PUBREL | SUBSCRIBE | 10 => 2,
      _ => 0,
    };
    if first >> 4 == 0 || first & 0x0f != flags {
      return Err(Bad::malformed("a packet starts with something else"));
    }
    Ok(head)
  }

  pub fn whole(&self) -> usize {
    self.size + self.length
  }
}

/// One direction of a connection.
pub struct Packets<R> {
  from: R,
  /// Read, but not taken yet.
  buffer: BytesMut,
}

impl<R: AsyncRead + Unpin> Packets<R> {
  /// `buffer` was read before.
  pub fn new(from: R, buffer: BytesMut) -> Self {
    Self { from, buffer }
  }

  pub fn seen(&self) -> &[u8] {
    &self.buffer
  }

  async fn more(&mut self) -> Result<(), Trouble> {
    self.buffer.reserve(PIECE);
    match self.from.read_buf(&mut self.buffer).await? {
      0 => Err(Trouble::Gone),
      _ => Ok(()),
    }
  }

  /// Looks at the next packet and leaves it there, so nothing is lost when nobody waits for the
  /// end of this.
  pub async fn head(&mut self) -> Result<Head, Trouble> {
    loop {
      if let Some(head) = Head::read(&self.buffer)? {
        return Ok(head);
      }
      self.more().await?;
    }
  }

  /// Whoever starts a packet also has to go on with it.
  pub async fn wait_for_more(&mut self) -> Result<(), Trouble> {
    let more = timeout(STALLED, self.more()).await;
    more.unwrap_or(Err(Trouble::Gone))
  }

  /// Waits until so many bytes can be seen.
  pub async fn wait_for(&mut self, count: usize) -> Result<(), Trouble> {
    while self.buffer.len() < count {
      self.wait_for_more().await?;
    }
    Ok(())
  }

  /// Exactly so many bytes, all at once.
  pub async fn take(&mut self, count: usize) -> Result<Bytes, Trouble> {
    self.wait_for(count).await?;
    Ok(self.buffer.split_to(count).freeze())
  }

  /// At least one byte and at most so many, as they come.
  pub async fn take_some(&mut self, most: usize) -> Result<Bytes, Trouble> {
    if self.buffer.is_empty() {
      self.wait_for_more().await?;
    }
    let count = self.buffer.len().min(most);
    Ok(self.buffer.split_to(count).freeze())
  }
}

/// Reads the first message of a device. What came after it is in `rest`.
///
/// # Errors
/// When it is something else, or the connection ends.
pub async fn read_connect(
  from: impl AsyncRead + Unpin,
  rest: &mut BytesMut,
) -> Result<Connect, Trouble> {
  let mut packets = Packets::new(from, std::mem::take(rest));
  let head = packets.head().await?;
  if head.kind != 1 {
    return Err(Bad::protocol("the first message isn't CONNECT").into());
  }
  if head.length > LARGEST_CONNECT {
    return Err(Bad::TOO_LARGE.into());
  }
  let whole = packets.take(head.whole()).await?;
  let connect = Connect::read(whole.get(head.size..).unwrap_or_default())?;
  *rest = packets.buffer;
  Ok(connect)
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::connect::tests::NEW;

  async fn read(bytes: &[u8]) -> Result<(Connect, BytesMut), Trouble> {
    let mut rest = BytesMut::new();
    let connect = read_connect(bytes, &mut rest).await?;
    Ok((connect, rest))
  }

  #[tokio::test]
  async fn reads_the_first_message_and_keeps_what_follows() {
    let length = u8::try_from(NEW.len()).expect("it is short");
    let bytes = [&[0x10, length], NEW, b"\xc0\0"].concat();
    let (connect, rest) = read(&bytes).await.expect("a good message");
    assert_eq!(connect.client, "ab");
    assert_eq!(rest, &b"\xc0\0"[..]);
    let cut = bytes.get(..length.into()).expect("it is shorter");
    assert!(matches!(read(cut).await, Err(Trouble::Gone)));
  }

  #[tokio::test]
  async fn refuses_other_protocols_at_their_first_bytes() {
    for bytes in [
      &b"GET / HTTP/1.1\r\n"[..],
      b"\x16\x03\x01\x02\0",
      b"SSH-2.0-x",
      b"\0\0",
      b"\x11\x05",
      b"\x32\x05",
    ] {
      assert!(
        matches!(read(bytes).await, Err(Trouble::Bad(_))),
        "{bytes:?}"
      );
    }
  }

  #[tokio::test]
  async fn refuses_a_first_message_that_is_too_large_before_it_comes() {
    // 64 KB and one byte.
    let bytes = [0x10, 0x81, 0x80, 0x04];
    let error = read(&bytes).await.expect_err("too large");
    assert!(matches!(error, Trouble::Bad(Bad::TOO_LARGE)));
  }
}
