use std::cell::Cell;
use std::future::poll_fn;
use std::io;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep, sleep};

/// The most that goes from one side to the other in one step.
const ROOM: usize = 64 * 1024;

thread_local! {
  /// Shared by all connections of a thread. A connection where nothing happens has no buffer.
  static SCRATCH: Cell<Option<Box<[u8]>>> = const { Cell::new(None) };
}

/// What went through a connection.
#[derive(Debug)]
pub struct Carried {
  pub to_server: u64,
  pub to_client: u64,
  pub end: End,
}

#[derive(Debug)]
pub enum End {
  /// Both sides said that they are done.
  Done,
  /// Nothing came for too long.
  Idle,
  Client(io::Error),
  Server(io::Error),
  /// `stop` was ready first.
  Stopped,
}

/// Carries bytes in both directions until both sides are done, one of them breaks, nothing comes
/// for `idle`, or `stop` is ready. A side that is done with sending can still receive. `pace` hears
/// how many bytes the client got, and says how long to wait before the next ones.
pub async fn carry<C, S>(
  mut client: C,
  mut server: S,
  idle: Duration,
  mut pace: impl FnMut(usize) -> Duration,
  stop: impl Future<Output = ()>,
) -> Carried
where
  C: AsyncRead + AsyncWrite + Unpin,
  S: AsyncRead + AsyncWrite + Unpin,
{
  let (mut up, mut down) = (Way::default(), Way::default());
  let mut stop = pin!(stop);
  let mut last = Instant::now();
  let mut timer = pin!(sleep(idle));
  let end = poll_fn(|cx| {
    if stop.as_mut().poll(cx).is_ready() {
      return Poll::Ready(End::Stopped);
    }
    let before = up.bytes + down.bytes;
    let from_client = up.poll(cx, &mut client, &mut server, &mut |_| Duration::ZERO);
    let from_server = down.poll(cx, &mut server, &mut client, &mut pace);
    for (result, reads_client) in [(&from_client, true), (&from_server, false)] {
      if let Poll::Ready(Err(broken)) = result {
        // Whoever we read from broke, or the other one while we wrote.
        let error = io::Error::new(broken.error.kind(), broken.error.to_string());
        return Poll::Ready(if reads_client == broken.while_reading {
          End::Client(error)
        } else {
          End::Server(error)
        });
      }
    }
    if from_client.is_ready() && from_server.is_ready() {
      return Poll::Ready(End::Done);
    }
    if up.bytes + down.bytes > before {
      last = Instant::now();
    }
    while timer.as_mut().poll(cx).is_ready() {
      if last + idle <= Instant::now() {
        return Poll::Ready(End::Idle);
      }
      timer.as_mut().reset(last + idle);
    }
    Poll::Pending
  })
  .await;
  Carried {
    to_server: up.bytes,
    to_client: down.bytes,
    end,
  }
}

/// One direction.
#[derive(Default)]
struct Way {
  bytes: u64,
  /// What the other side hasn't taken yet.
  left: Vec<u8>,
  taken: usize,
  pause: Option<Pin<Box<Sleep>>>,
  has_ended: bool,
  needs_flush: bool,
  is_done: bool,
}

struct Broken {
  error: io::Error,
  while_reading: bool,
}

fn writing(error: io::Error) -> Broken {
  Broken {
    error,
    while_reading: false,
  }
}

impl Way {
  fn poll<R, W>(
    &mut self,
    cx: &mut Context<'_>,
    from: &mut R,
    to: &mut W,
    pace: &mut dyn FnMut(usize) -> Duration,
  ) -> Poll<Result<(), Broken>>
  where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
  {
    if self.is_done {
      return Poll::Ready(Ok(()));
    }
    loop {
      if self.write_left(cx, to, pace)?.is_pending() {
        return Poll::Pending;
      }
      if self.has_ended {
        ready!(Pin::new(to).poll_shutdown(cx)).map_err(writing)?;
        self.is_done = true;
        return Poll::Ready(Ok(()));
      }
      if let Some(pause) = &mut self.pause {
        let is_over = pause.as_mut().poll(cx);
        if is_over.is_pending() {
          return self.flush(cx, to);
        }
        self.pause = None;
      }
      let mut scratch = SCRATCH
        .take()
        .unwrap_or_else(|| vec![0; ROOM].into_boxed_slice());
      let step = self.read_and_write(cx, from, to, pace, &mut scratch);
      SCRATCH.set(Some(scratch));
      if step?.is_pending() {
        return self.flush(cx, to);
      }
    }
  }

  /// What has no other place to go waits in `left`.
  fn read_and_write<R, W>(
    &mut self,
    cx: &mut Context<'_>,
    from: &mut R,
    to: &mut W,
    pace: &mut dyn FnMut(usize) -> Duration,
    scratch: &mut [u8],
  ) -> Result<Poll<()>, Broken>
  where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
  {
    let mut buffer = ReadBuf::new(scratch);
    match Pin::new(from).poll_read(cx, &mut buffer) {
      Poll::Pending => return Ok(Poll::Pending),
      Poll::Ready(Ok(())) => {}
      Poll::Ready(Err(error)) => {
        return Err(Broken {
          error,
          while_reading: true,
        });
      }
    }
    let mut rest = buffer.filled();
    if rest.is_empty() {
      self.has_ended = true;
    }
    while !rest.is_empty() {
      let Poll::Ready(count) = Pin::new(&mut *to).poll_write(cx, rest) else {
        self.left = rest.to_vec();
        self.taken = 0;
        break;
      };
      let count = self.wrote(count, pace)?;
      rest = rest.get(count..).unwrap_or_default();
    }
    Ok(Poll::Ready(()))
  }

  fn write_left<W: AsyncWrite + Unpin>(
    &mut self,
    cx: &mut Context<'_>,
    to: &mut W,
    pace: &mut dyn FnMut(usize) -> Duration,
  ) -> Result<Poll<()>, Broken> {
    while let Some(rest) = self.left.get(self.taken..).filter(|rest| !rest.is_empty()) {
      let Poll::Ready(count) = Pin::new(&mut *to).poll_write(cx, rest) else {
        return Ok(Poll::Pending);
      };
      self.taken += self.wrote(count, pace)?;
    }
    self.left = Vec::new();
    self.taken = 0;
    Ok(Poll::Ready(()))
  }

  fn wrote(
    &mut self,
    count: io::Result<usize>,
    pace: &mut dyn FnMut(usize) -> Duration,
  ) -> Result<usize, Broken> {
    let count = count.map_err(writing)?;
    if count == 0 {
      return Err(writing(io::ErrorKind::WriteZero.into()));
    }
    self.bytes += u64::try_from(count).unwrap_or(0);
    self.needs_flush = true;
    let wait = pace(count);
    if !wait.is_zero() {
      self.pause = Some(Box::pin(sleep(wait)));
    }
    Ok(count)
  }

  /// TLS keeps bytes back until somebody asks for them.
  fn flush<W: AsyncWrite + Unpin>(
    &mut self,
    cx: &mut Context<'_>,
    to: &mut W,
  ) -> Poll<Result<(), Broken>> {
    if self.needs_flush {
      ready!(Pin::new(to).poll_flush(cx)).map_err(writing)?;
      self.needs_flush = false;
    }
    Poll::Pending
  }
}

#[cfg(test)]
mod tests {
  use std::future::pending;

  use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
  use tokio::task::JoinHandle;

  use super::*;

  const MINUTE: Duration = Duration::from_secs(60);

  /// The far ends of both sides, with narrow pipes between them.
  fn start(
    idle: Duration,
    pace: impl FnMut(usize) -> Duration + Send + 'static,
  ) -> (DuplexStream, DuplexStream, JoinHandle<Carried>) {
    let (client, near_client) = duplex(100);
    let (server, near_server) = duplex(70);
    let task = tokio::spawn(carry(near_client, near_server, idle, pace, pending()));
    (client, server, task)
  }

  #[tokio::test]
  async fn a_side_that_is_done_still_gets_its_answer() {
    let (mut client, mut server, task) = start(MINUTE, |_| Duration::ZERO);
    let question: Vec<u8> = (0..=255).cycle().take(200_000).collect();
    let sent = question.clone();
    let asking = tokio::spawn(async move {
      client.write_all(&sent).await.expect("sent");
      client.shutdown().await.expect("done");
      let mut answer = Vec::new();
      client.read_to_end(&mut answer).await.expect("an answer");
      answer
    });
    let mut got = Vec::new();
    server.read_to_end(&mut got).await.expect("the question");
    assert!(got == question);
    server.write_all(b"thanks").await.expect("sent");
    drop(server);
    assert_eq!(asking.await.expect("an answer"), b"thanks");
    let carried = task.await.expect("an end");
    assert_eq!((carried.to_server, carried.to_client), (200_000, 6));
    assert!(matches!(carried.end, End::Done));
  }

  #[tokio::test(start_paused = true)]
  async fn silence_ends_it_but_a_slow_talk_does_not() {
    let (mut client, mut server, task) = start(MINUTE, |_| Duration::ZERO);
    for _ in 0..5 {
      sleep(MINUTE / 2).await;
      client.write_all(b"a").await.expect("still open");
      server.read_u8().await.expect("a byte");
    }
    let start = Instant::now();
    let carried = task.await.expect("an end");
    assert!(matches!(carried.end, End::Idle));
    assert!(start.elapsed() <= MINUTE + Duration::from_secs(1));
    assert_eq!(carried.to_server, 5);
  }

  #[tokio::test(start_paused = true)]
  async fn only_the_client_is_slowed_down() {
    let pace = |count: usize| Duration::from_millis(u64::try_from(count).unwrap_or(0));
    let (mut client, mut server, _task) = start(MINUTE, pace);
    let start = Instant::now();
    let reading = tokio::spawn(async move {
      server.read_exact(&mut [0; 3000]).await.expect("all of it");
      server.write_all(&[1; 3000]).await.expect("sent");
      server
    });
    client.write_all(&[1; 3000]).await.expect("sent");
    client.read_exact(&mut [0; 3000]).await.expect("all of it");
    let time = start.elapsed();
    assert!(
      (Duration::from_millis(2500)..Duration::from_secs(4)).contains(&time),
      "{time:?}"
    );
    drop(reading.await);
  }

  #[tokio::test]
  async fn says_who_broke_the_connection() {
    let (client, mut server, task) = start(MINUTE, |_| Duration::ZERO);
    drop(client);
    // The client is gone, and what the server says reaches nobody.
    let _ = server.write_all(&[0; 1000]).await;
    let carried = task.await.expect("an end");
    assert!(matches!(carried.end, End::Client(_)), "{carried:?}");
  }
}
