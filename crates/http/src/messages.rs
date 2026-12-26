//! `WebSocket`s whose text messages the gateway reads and changes. The rest passes as it is.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::io::{
  AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, split,
};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};

use crate::websocket::{GOODBYE, GOODBYE_TO_BACKEND, GOODBYE_TO_CLIENT};

const BUFFER: usize = 16 * 1024;
/// The longest text message, in bytes.
const LONGEST: usize = 1024 * 1024;
const FINAL: u8 = 0x80;
const COMPRESSED: u8 = 0x40;
const MASKED: u8 = 0x80;
const TEXT: u8 = 1;
/// From this one on, frames are about the connection, and may come between the parts of a message.
const CONTROL: u8 = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
  ToBackend,
  ToClient,
}

/// Carries messages both ways like [`crate::carry_websocket`]. `change` sees each text message, and
/// gives back another one or `None`. The two ends must not have agreed on compression.
///
/// # Errors
/// When a connection breaks or stays silent, or a message is too long.
pub async fn carry_messages<C, B>(
  client: C,
  backend: B,
  idle: Duration,
  stop: watch::Receiver<bool>,
  change: impl Fn(Direction, &str) -> Option<String>,
) -> io::Result<()>
where
  C: AsyncRead + AsyncWrite,
  B: AsyncRead + AsyncWrite,
{
  let (from_client, to_client) = split(client);
  let (from_backend, to_backend) = split(backend);
  let moved = AtomicBool::new(false);
  let of = |direction| {
    let change = &change;
    move |text: &str| change(direction, text)
  };
  let to_backend = Way {
    from: BufReader::with_capacity(BUFFER, from_client),
    to: to_backend,
    masks: true,
    goodbye: &GOODBYE_TO_BACKEND,
    moved: &moved,
    change: of(Direction::ToBackend),
  };
  let to_client = Way {
    from: BufReader::with_capacity(BUFFER, from_backend),
    to: to_client,
    masks: false,
    goodbye: &GOODBYE_TO_CLIENT,
    moved: &moved,
    change: of(Direction::ToClient),
  };
  let both = async { tokio::try_join!(to_backend.carry(stop.clone()), to_client.carry(stop)) };
  let silence = async {
    loop {
      sleep(idle).await;
      if !moved.swap(false, Ordering::Relaxed) {
        return;
      }
    }
  };
  tokio::select! {
    done = both => done.map(|_| ()),
    () = silence => Err(io::ErrorKind::TimedOut.into()),
  }
}

/// One direction.
struct Way<'a, R, W, F> {
  from: BufReader<R>,
  to: W,
  /// Whether what goes out has to be masked.
  masks: bool,
  goodbye: &'a [u8],
  moved: &'a AtomicBool,
  change: F,
}

struct Head {
  first: u8,
  mask: Option<[u8; 4]>,
  length: u64,
}

fn broken(why: &'static str) -> io::Error {
  io::Error::new(io::ErrorKind::InvalidData, why)
}

impl<R, W, F> Way<'_, R, W, F>
where
  R: AsyncRead + Unpin,
  W: AsyncWrite + Unpin,
  F: Fn(&str) -> Option<String>,
{
  async fn carry(mut self, mut stop: watch::Receiver<bool>) -> io::Result<()> {
    // The parts of a text message until its last one.
    let mut text: Option<Vec<u8>> = None;
    loop {
      let stopping = async {
        // Without a sender, nobody will ever stop it.
        if stop.wait_for(|stop| *stop).await.is_err() {
          std::future::pending::<()>().await;
        }
      };
      tokio::select! {
        bytes = self.from.fill_buf() => if bytes?.is_empty() {
          return self.to.shutdown().await;
        },
        () = stopping => return self.say_goodbye().await,
      }
      self.moved.store(true, Ordering::Relaxed);
      let head = self.read_head().await?;
      let kind = head.first & 0x0f;
      let is_text = kind == TEXT || (kind == 0 && text.is_some());
      if !is_text {
        self.pass(&head).await?;
        continue;
      }
      if head.first & COMPRESSED != 0 {
        return Err(broken("a message is compressed, which nobody agreed on"));
      }
      let message = text.get_or_insert_default();
      self.read_part(&head, message).await?;
      if head.first & FINAL != 0
        && let Some(message) = text.take()
      {
        let changed = std::str::from_utf8(&message).ok().and_then(&self.change);
        let message = changed.map_or(message, String::into_bytes);
        self.write_text(message).await?;
      }
    }
  }

  async fn say_goodbye(mut self) -> io::Result<()> {
    self.to.write_all(self.goodbye).await?;
    self.to.flush().await?;
    // The other end answers with its own goodbye, which nobody needs any more.
    let mut nowhere = tokio::io::sink();
    let rest = tokio::io::copy(&mut self.from, &mut nowhere);
    let _ = timeout(GOODBYE, rest).await;
    self.to.shutdown().await
  }

  async fn read_head(&mut self) -> io::Result<Head> {
    let first = self.from.read_u8().await?;
    let second = self.from.read_u8().await?;
    let length = match second & 0x7f {
      126 => u64::from(self.from.read_u16().await?),
      127 => self.from.read_u64().await?,
      short => u64::from(short),
    };
    let mut mask = [0; 4];
    let is_masked = second & MASKED != 0;
    if is_masked {
      self.from.read_exact(&mut mask).await?;
    }
    if first & 0x0f >= CONTROL && length > 125 {
      return Err(broken("a frame about the connection is too long"));
    }
    Ok(Head {
      first,
      mask: is_masked.then_some(mask),
      length,
    })
  }

  /// A frame that nobody reads here, with the mask that it came with.
  async fn pass(&mut self, head: &Head) -> io::Result<()> {
    self.write_head(head.first, head.mask, head.length).await?;
    let mut frame = (&mut self.from).take(head.length);
    let mut left = head.length;
    while left > 0 {
      let bytes = frame.fill_buf().await?;
      let count = bytes.len();
      if count == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
      }
      self.to.write_all(bytes).await?;
      frame.consume(count);
      left -= count as u64;
      self.moved.store(true, Ordering::Relaxed);
    }
    self.to.flush().await
  }

  async fn read_part(&mut self, head: &Head, message: &mut Vec<u8>) -> io::Result<()> {
    let start = message.len();
    let length = usize::try_from(head.length).unwrap_or(usize::MAX);
    if length > LONGEST - start.min(LONGEST) {
      return Err(broken("a message is too long"));
    }
    let mut part = (&mut self.from).take(head.length);
    if part.read_to_end(message).await? < length {
      return Err(io::ErrorKind::UnexpectedEof.into());
    }
    if let Some(mask) = head.mask {
      apply(mask, message.get_mut(start..).unwrap_or_default());
    }
    Ok(())
  }

  async fn write_text(&mut self, mut message: Vec<u8>) -> io::Result<()> {
    let mask = self.masks.then(|| fastrand::u32(..).to_be_bytes());
    let length = message.len() as u64;
    self.write_head(FINAL | TEXT, mask, length).await?;
    if let Some(mask) = mask {
      apply(mask, &mut message);
    }
    self.to.write_all(&message).await?;
    self.to.flush().await
  }

  async fn write_head(&mut self, first: u8, mask: Option<[u8; 4]>, length: u64) -> io::Result<()> {
    let masked = if mask.is_some() { MASKED } else { 0 };
    let mut head = vec![first];
    match (u8::try_from(length), u16::try_from(length)) {
      (Ok(length @ 0..=125), _) => head.push(masked | length),
      (_, Ok(length)) => {
        head.push(masked | 126);
        head.extend(length.to_be_bytes());
      }
      _ => {
        head.push(masked | 127);
        head.extend(length.to_be_bytes());
      }
    }
    head.extend(
      mask
        .unwrap_or_default()
        .iter()
        .take(4 * usize::from(mask.is_some())),
    );
    self.to.write_all(&head).await
  }
}

fn apply(mask: [u8; 4], bytes: &mut [u8]) {
  for (byte, mask) in bytes.iter_mut().zip(mask.iter().cycle()) {
    *byte ^= mask;
  }
}

#[cfg(test)]
mod tests {
  use tokio::io::{DuplexStream, duplex};
  use tokio::task::JoinHandle;

  use super::*;

  struct Both {
    client: DuplexStream,
    backend: DuplexStream,
    stop: watch::Sender<bool>,
    carrying: JoinHandle<io::Result<()>>,
  }

  fn start() -> Both {
    let (client, inner) = duplex(5_000_000);
    let (backend, other) = duplex(5_000_000);
    let (stop, stopping) = watch::channel(false);
    let change = |direction, text: &str| {
      let new = format!("{direction:?} {text}");
      (text != "stay").then_some(new)
    };
    let idle = Duration::from_secs(9);
    let carrying = tokio::spawn(carry_messages(inner, other, idle, stopping, change));
    Both {
      client,
      backend,
      stop,
      carrying,
    }
  }

  fn frame(first: u8, text: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let length = u8::try_from(text.len()).expect("a short one");
    let mut bytes = vec![first, length | if mask.is_some() { 0x80 } else { 0 }];
    bytes.extend(mask.iter().flatten());
    let mut text = text.to_vec();
    apply(mask.unwrap_or_default(), &mut text);
    bytes.extend(text);
    bytes
  }

  async fn read(stream: &mut DuplexStream, count: usize) -> Vec<u8> {
    let mut bytes = vec![0; count];
    let read = timeout(Duration::from_secs(5), stream.read_exact(&mut bytes)).await;
    read.expect("in time").expect("bytes");
    bytes
  }

  #[tokio::test]
  async fn changes_text_in_both_directions() {
    let mut both = start();
    let sent = frame(0x81, b"stay", None);
    both.backend.write_all(&sent).await.expect("sent");
    assert_eq!(read(&mut both.client, sent.len()).await, sent);
    let sent = frame(0x81, b"hi", None);
    both.backend.write_all(&sent).await.expect("sent");
    let wanted = frame(0x81, b"ToClient hi", None);
    assert_eq!(read(&mut both.client, wanted.len()).await, wanted);
    let sent = frame(0x81, b"hi", Some([1, 2, 3, 4]));
    both.client.write_all(&sent).await.expect("sent");
    let got = read(&mut both.backend, 6 + 12).await;
    let mask = got[2..6].try_into().expect("a mask");
    assert_eq!(got, frame(0x81, b"ToBackend hi", Some(mask)));
  }

  #[tokio::test]
  async fn joins_the_parts_of_a_message_and_passes_the_rest() {
    let mut both = start();
    let ping = frame(0x89, b"?", None);
    let binary = [frame(2, &[1], None), frame(0x80, &[2], None)].concat();
    let parts = [
      frame(1, b"a", None),
      ping.clone(),
      frame(0x80, b"b", None),
      binary.clone(),
    ];
    for byte in parts.concat() {
      both.backend.write_all(&[byte]).await.expect("sent");
    }
    let wanted = [ping, frame(0x81, b"ToClient ab", None), binary].concat();
    assert_eq!(read(&mut both.client, wanted.len()).await, wanted);
  }

  #[tokio::test]
  async fn long_messages_have_a_limit() {
    let long = |length: usize| {
      let mut bytes = vec![0x81, 127];
      bytes.extend((length as u64).to_be_bytes());
      bytes.extend(vec![b'x'; length]);
      bytes
    };
    let mut both = start();
    let sent = long(LONGEST);
    both.backend.write_all(&sent).await.expect("sent");
    let got = read(&mut both.client, 10 + 9 + LONGEST).await;
    assert_eq!(&got[10..20], b"ToClient x");
    both
      .backend
      .write_all(&long(LONGEST + 1))
      .await
      .expect("sent");
    let end = both.carrying.await.expect("no panic");
    assert!(end.is_err());
    for wrong in [&[0xc1, 1, 0][..], &[0x89, 126, 0, 200], &[0x81, 5, b'h']] {
      let mut both = start();
      both.backend.write_all(wrong).await.expect("sent");
      both.backend.shutdown().await.expect("closed");
      assert!(both.carrying.await.expect("no panic").is_err());
    }
  }

  #[tokio::test]
  async fn says_goodbye_to_both_sides() {
    let mut both = start();
    both.stop.send(true).expect("somebody listens");
    let to_client = read(&mut both.client, GOODBYE_TO_CLIENT.len()).await;
    assert_eq!(to_client, GOODBYE_TO_CLIENT);
    let to_backend = read(&mut both.backend, GOODBYE_TO_BACKEND.len()).await;
    assert_eq!(to_backend, GOODBYE_TO_BACKEND);
    drop((both.client, both.backend));
    assert!(both.carrying.await.expect("no panic").is_ok());
  }
}
