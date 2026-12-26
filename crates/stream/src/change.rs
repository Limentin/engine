//! TCP connections whose bytes somebody reads and changes on their way.

use std::io;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split};
use tokio::time::sleep;

use crate::{Carried, End};

/// The most that `change` gets at once.
const ROOM: usize = 16 * 1024;

/// Carries bytes like [`crate::carry`]. `change` gets what one side sent, with `true` for the
/// client, and gives back what the other side gets.
pub async fn carry_changed<C, S, Changing>(
  client: C,
  server: S,
  idle: Duration,
  mut pace: impl FnMut(usize) -> Duration,
  stop: impl Future<Output = ()>,
  change: impl Fn(bool, Vec<u8>) -> Changing,
) -> Carried
where
  C: AsyncRead + AsyncWrite,
  S: AsyncRead + AsyncWrite,
  Changing: Future<Output = io::Result<Vec<u8>>>,
{
  let (from_client, to_client) = split(client);
  let (from_server, to_server) = split(server);
  let moved = AtomicBool::new(false);
  let (up, down) = (AtomicU64::new(0), AtomicU64::new(0));
  let to_server = Way {
    from: from_client,
    to: to_server,
    moved: &moved,
    bytes: &up,
  };
  let to_client = Way {
    from: from_server,
    to: to_client,
    moved: &moved,
    bytes: &down,
  };
  let end = {
    let up = to_server.carry(|bytes| change(true, bytes), |_| Duration::ZERO);
    let down = to_client.carry(|bytes| change(false, bytes), &mut pace);
    // Each end knows which side broke: the one that we read from, or the one that we wrote to.
    let up = async { up.await.map_err(|broken| broken.end(true)) };
    let down = async { down.await.map_err(|broken| broken.end(false)) };
    let both = async { tokio::try_join!(up, down) };
    let silence = async {
      loop {
        sleep(idle).await;
        if !moved.swap(false, Ordering::Relaxed) {
          return;
        }
      }
    };
    let mut stop = pin!(stop);
    tokio::select! {
      biased;
      () = &mut stop => End::Stopped,
      done = both => done.map_or_else(|end| end, |_| End::Done),
      () = silence => End::Idle,
    }
  };
  Carried {
    to_server: up.into_inner(),
    to_client: down.into_inner(),
    end,
  }
}

struct Way<'a, R, W> {
  from: R,
  to: W,
  moved: &'a AtomicBool,
  bytes: &'a AtomicU64,
}

struct Broken {
  error: io::Error,
  while_reading: bool,
}

impl Broken {
  fn end(self, reads_client: bool) -> End {
    if reads_client == self.while_reading {
      End::Client(self.error)
    } else {
      End::Server(self.error)
    }
  }
}

fn reading(error: io::Error) -> Broken {
  Broken {
    error,
    while_reading: true,
  }
}

fn writing(error: io::Error) -> Broken {
  Broken {
    error,
    while_reading: false,
  }
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Way<'_, R, W> {
  async fn carry<Changing>(
    mut self,
    change: impl Fn(Vec<u8>) -> Changing,
    mut pace: impl FnMut(usize) -> Duration,
  ) -> Result<(), Broken>
  where
    Changing: Future<Output = io::Result<Vec<u8>>>,
  {
    loop {
      let mut bytes = Vec::with_capacity(ROOM);
      let mut limited = (&mut self.from).take(ROOM as u64);
      if limited.read_buf(&mut bytes).await.map_err(reading)? == 0 {
        return self.to.shutdown().await.map_err(writing);
      }
      self.moved.store(true, Ordering::Relaxed);
      let bytes = change(bytes).await.map_err(reading)?;
      self.to.write_all(&bytes).await.map_err(writing)?;
      self.to.flush().await.map_err(writing)?;
      self.moved.store(true, Ordering::Relaxed);
      self.bytes.fetch_add(bytes.len() as u64, Ordering::Relaxed);
      let pause = pace(bytes.len());
      if !pause.is_zero() {
        sleep(pause).await;
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use tokio::io::duplex;
  use tokio::time::timeout;

  use super::*;

  async fn change(by_client: bool, mut bytes: Vec<u8>) -> io::Result<Vec<u8>> {
    if bytes == b"stop" {
      return Err(io::ErrorKind::InvalidData.into());
    }
    if by_client {
      bytes.make_ascii_uppercase();
    }
    bytes.push(b'!');
    Ok(bytes)
  }

  #[tokio::test]
  async fn changes_both_directions_until_both_are_done() {
    let (mut client, inner) = duplex(1000);
    let (mut server, other) = duplex(1000);
    let idle = Duration::from_secs(9);
    let never = std::future::pending();
    let carrying = tokio::spawn(carry_changed(
      inner,
      other,
      idle,
      |_| Duration::ZERO,
      never,
      change,
    ));
    client.write_all(b"hi").await.expect("sent");
    let mut got = [0; 3];
    server.read_exact(&mut got).await.expect("bytes");
    assert_eq!(&got, b"HI!");
    client.shutdown().await.expect("closed");
    server.write_all(b"you").await.expect("sent");
    server.shutdown().await.expect("closed");
    let mut got = Vec::new();
    client.read_to_end(&mut got).await.expect("bytes");
    assert_eq!(got, b"you!");
    let carried = carrying.await.expect("no panic");
    assert!(matches!(carried.end, End::Done));
    assert_eq!((carried.to_server, carried.to_client), (3, 4));
  }

  #[tokio::test]
  async fn ends_when_somebody_says_stop_or_nothing() {
    for (text, idle) in [(&b"stop"[..], 9_000), (b"", 20)] {
      let (mut client, inner) = duplex(1000);
      let (_server, other) = duplex(1000);
      client.write_all(text).await.expect("sent");
      let idle = Duration::from_millis(idle);
      let never = std::future::pending();
      let carried = carry_changed(inner, other, idle, |_| Duration::ZERO, never, change);
      let carried = timeout(Duration::from_secs(5), carried).await;
      let end = carried.expect("in time").end;
      assert_eq!(matches!(end, End::Client(_)), !text.is_empty());
      assert_eq!(matches!(end, End::Idle), text.is_empty());
    }
  }
}
