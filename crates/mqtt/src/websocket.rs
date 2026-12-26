//! MQTT inside of a WebSocket (section 6): browsers have no other way. The borders of frames mean
//! nothing, only the bytes in them count.

use std::io;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, duplex, split};
use tokio::sync::mpsc;

/// What waits between a WebSocket and the one who reads it.
const BUFFER: usize = 8 * 1024;
/// Pings that wait for an answer. A client that sends more has to wait too.
const PINGS: usize = 4;
const CLOSE: u8 = 0x88;
const PONG: u8 = 0x8a;
const BINARY: u8 = 0x82;

/// Takes the frames off. The other end of what comes back has only their bytes, and the future has
/// to run as long as that is used.
pub fn accept<S>(socket: S) -> (DuplexStream, impl Future<Output = ()>)
where
  S: AsyncRead + AsyncWrite,
{
  let (inside, outside) = duplex(BUFFER);
  let carry = async move {
    let (mut from_client, mut to_client) = split(socket);
    let (mut from_inside, mut to_inside) = split(outside);
    let (pings, mut waiting) = mpsc::channel::<Bytes>(PINGS);
    let up = async {
      let end = unwrap(&mut from_client, &mut to_inside, &pings).await;
      let _ = to_inside.shutdown().await;
      // The other direction may still have something to say, and ends by itself.
      if end.is_ok() {
        std::future::pending::<()>().await;
      }
    };
    let down = async {
      let _ = wrap(&mut from_inside, &mut to_client, &mut waiting).await;
    };
    tokio::select! {
      () = up => {}
      () = down => {}
    }
  };
  (inside, carry)
}

fn bad(why: &'static str) -> io::Error {
  io::Error::new(io::ErrorKind::InvalidData, why)
}

/// Reads frames until the client closes the WebSocket.
async fn unwrap(
  from: &mut (impl AsyncRead + Unpin),
  to: &mut (impl AsyncWrite + Unpin),
  pings: &mpsc::Sender<Bytes>,
) -> io::Result<()> {
  let mut buffer = vec![0; BUFFER];
  loop {
    let first = from.read_u8().await?;
    let second = from.read_u8().await?;
    if first & 0x70 != 0 || second & 0x80 == 0 {
      return Err(bad("a frame with extensions, or without a mask"));
    }
    let mut left = match second & 0x7f {
      126 => u64::from(from.read_u16().await?),
      127 => from.read_u64().await?,
      short => u64::from(short),
    };
    let mut mask = from.read_u32().await?;
    let kind = first & 0x0f;
    if kind >= 8 {
      if left > 125 || first & 0x80 == 0 {
        return Err(bad("a control frame that is too long"));
      }
      let mut body = BytesMut::zeroed(usize::try_from(left).unwrap_or(0));
      from.read_exact(&mut body).await?;
      unmask(&mut body, &mut mask);
      match kind {
        8 => return Ok(()),
        9 => {
          let _ = pings.send(body.freeze()).await;
        }
        10 => {}
        _ => return Err(bad("a frame of an unknown kind")),
      }
      continue;
    }
    // MQTT is never text (section 6.0).
    if kind != 0 && kind != 2 {
      return Err(bad("a frame that isn't binary"));
    }
    while left > 0 {
      let most = usize::try_from(left).unwrap_or(BUFFER).min(BUFFER);
      let count = from
        .read(buffer.get_mut(..most).unwrap_or_default())
        .await?;
      if count == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
      }
      let piece = buffer.get_mut(..count).unwrap_or_default();
      unmask(piece, &mut mask);
      to.write_all(piece).await?;
      left -= u64::try_from(count).unwrap_or(left);
    }
  }
}

/// The mask goes on where it stopped before.
fn unmask(bytes: &mut [u8], mask: &mut u32) {
  for byte in bytes {
    let [first, ..] = mask.to_be_bytes();
    *byte ^= first;
    *mask = mask.rotate_left(8);
  }
}

async fn wrap(
  from: &mut (impl AsyncRead + Unpin),
  to: &mut (impl AsyncWrite + Unpin),
  pings: &mut mpsc::Receiver<Bytes>,
) -> io::Result<()> {
  let mut buffer = vec![0; BUFFER];
  loop {
    let (kind, body) = tokio::select! {
      Some(ping) = pings.recv() => (PONG, ping),
      count = from.read(&mut buffer) => match count? {
        0 => (CLOSE, Bytes::from_static(&[0x03, 0xe8])),
        count => (BINARY, Bytes::copy_from_slice(buffer.get(..count).unwrap_or_default())),
      },
    };
    let mut frame = BytesMut::with_capacity(body.len() + 4);
    frame.put_u8(kind);
    match u8::try_from(body.len()) {
      Ok(length @ ..126) => frame.put_u8(length),
      // The buffer is smaller than that.
      _ => {
        frame.put_u8(126);
        frame.put_u16(u16::try_from(body.len()).unwrap_or(u16::MAX));
      }
    }
    frame.put_slice(&body);
    to.write_all(&frame).await?;
    to.flush().await?;
    if kind == CLOSE {
      return to.shutdown().await;
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn frame(first: u8, body: &[u8]) -> Vec<u8> {
    let length = u8::try_from(body.len()).expect("it is short");
    let mask = [1, 2, 3, 4];
    let masked = body.iter().zip(mask.iter().cycle()).map(|(a, b)| a ^ b);
    let mut frame = vec![first, 0x80 | length];
    frame.extend(mask);
    frame.extend(masked);
    frame
  }

  #[tokio::test]
  async fn bytes_come_out_whatever_the_frames_are() {
    let (mut browser, socket) = duplex(1024);
    let (mut inside, carry) = accept(socket);
    tokio::spawn(carry);
    let frames = [
      frame(0x02, b"hel"),
      frame(0x89, b"ping"),
      frame(0x80, b"lo"),
    ];
    // Byte by byte, so that nothing depends on what arrives together.
    for byte in frames.concat() {
      browser.write_all(&[byte]).await.expect("it is open");
    }
    let mut hello = [0; 5];
    inside.read_exact(&mut hello).await.expect("five bytes");
    assert_eq!(&hello, b"hello");
    let mut pong = [0; 6];
    browser.read_exact(&mut pong).await.expect("an answer");
    assert_eq!(&pong, b"\x8a\x04ping");
    inside.write_all(b"yes").await.expect("it is open");
    drop(inside);
    let mut rest = Vec::new();
    browser.read_to_end(&mut rest).await.expect("it is open");
    assert_eq!(rest, b"\x82\x03yes\x88\x02\x03\xe8");
  }

  #[tokio::test]
  async fn wrong_frames_end_it() {
    for bad in [
      frame(0x81, b"text"),
      frame(0xc2, b"packed"),
      frame(0x09, b"in parts"),
      frame(0x8b, b""),
      vec![0x82, 1, 7],
    ] {
      let (mut browser, socket) = duplex(1024);
      let (mut inside, carry) = accept(socket);
      browser.write_all(&bad).await.expect("it is open");
      carry.await;
      let mut rest = Vec::new();
      inside.read_to_end(&mut rest).await.expect("it is closed");
      assert!(rest.is_empty(), "{bad:?}");
    }
  }
}
