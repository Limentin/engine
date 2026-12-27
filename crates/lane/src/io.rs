//! Reading and writing with a limit on how long nothing may move.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use limentin_workers::Buffer;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep, sleep_until};

/// Longer than anybody waits.
const FOR_EVER: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// The clock of one connection. Most waits end long before their limit, so it is set as rarely as
/// possible: it rings too early sometimes, and then it is set to the right time.
#[derive(Default)]
pub struct Clock(Option<Pin<Box<Sleep>>>);

pub fn after(time: Duration) -> Instant {
  let now = Instant::now();
  now.checked_add(time).unwrap_or(now + FOR_EVER)
}

impl Clock {
  fn poll(&mut self, cx: &mut Context<'_>, end: Instant) -> Poll<()> {
    let sleep = self.0.get_or_insert_with(|| Box::pin(sleep_until(end)));
    if sleep.deadline() > end {
      sleep.as_mut().reset(end);
    }
    loop {
      ready!(sleep.as_mut().poll(cx));
      if Instant::now() >= end {
        return Poll::Ready(());
      }
      sleep.as_mut().reset(end);
    }
  }

  /// Does something until `end`. `None` when the time is over.
  pub async fn until<T>(
    &mut self,
    end: Instant,
    mut work: impl FnMut(&mut Context<'_>) -> Poll<T>,
  ) -> Option<T> {
    poll_fn(|cx| match work(cx) {
      Poll::Ready(done) => Poll::Ready(Some(done)),
      Poll::Pending => self.poll(cx, end).map(|()| None),
    })
    .await
  }

  /// The same for as long as `limit`, which only starts when there is something to wait for.
  pub async fn within<T>(
    &mut self,
    limit: Duration,
    mut work: impl FnMut(&mut Context<'_>) -> Poll<T>,
  ) -> Option<T> {
    let mut end = None;
    poll_fn(|cx| match work(cx) {
      Poll::Ready(done) => Poll::Ready(Some(done)),
      Poll::Pending => {
        let end = *end.get_or_insert_with(|| after(limit));
        self.poll(cx, end).map(|()| None)
      }
    })
    .await
  }
}

/// Reads what is there. `0`: nothing more will come. While it waits, an empty buffer has no memory.
pub fn poll_read<S>(
  stream: &mut S,
  cx: &mut Context<'_>,
  buffer: &mut Buffer,
) -> Poll<io::Result<usize>>
where
  S: AsyncRead + Unpin,
{
  let mut room = ReadBuf::new(buffer.room());
  match Pin::new(stream).poll_read(cx, &mut room) {
    Poll::Ready(Ok(())) => {
      let count = room.filled().len();
      buffer.came(count);
      Poll::Ready(Ok(count))
    }
    Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
    Poll::Pending => {
      buffer.let_go();
      Poll::Pending
    }
  }
}

/// Writes the pieces, one after the other, and stops when nothing moves for as long as `limit`.
pub async fn send<S>(
  stream: &mut S,
  clock: &mut Clock,
  limit: Duration,
  pieces: [&[u8]; 3],
) -> io::Result<()>
where
  S: AsyncWrite + Unpin,
{
  let late = || io::Error::from(io::ErrorKind::TimedOut);
  let mut slices = pieces.map(io::IoSlice::new);
  let mut left = slices.as_mut_slice();
  loop {
    // Without the empty ones at both ends.
    io::IoSlice::advance_slices(&mut left, 0);
    while left.last().is_some_and(|last| last.is_empty()) {
      let rest = left.len() - 1;
      left = left.get_mut(..rest).unwrap_or_default();
    }
    if left.is_empty() {
      break;
    }
    let write = clock.within(limit, |cx| {
      let stream = Pin::new(&mut *stream);
      match &*left {
        [only] => stream.poll_write(cx, only),
        many => stream.poll_write_vectored(cx, many),
      }
    });
    let count = write.await.ok_or_else(late)??;
    if count == 0 {
      return Err(io::ErrorKind::WriteZero.into());
    }
    io::IoSlice::advance_slices(&mut left, count);
  }
  let flush = clock.within(limit, |cx| Pin::new(&mut *stream).poll_flush(cx));
  flush.await.ok_or_else(late)?
}

#[cfg(test)]
mod tests {

  use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

  use super::*;

  #[tokio::test(start_paused = true)]
  async fn a_clock_rings_at_the_right_time_whatever_was_before() {
    let mut clock = Clock::default();
    let start = Instant::now();
    for (seconds, wanted) in [(5, 5), (60, 65), (1, 66)] {
      let never = clock.within(Duration::from_secs(seconds), |_| Poll::<()>::Pending);
      assert_eq!(never.await, None);
      assert_eq!(start.elapsed().as_secs(), wanted);
    }
    let long = clock.within(Duration::MAX, |_| Poll::Ready(1));
    assert_eq!(long.await, Some(1));
  }

  #[tokio::test]
  async fn writes_all_pieces_through_a_narrow_pipe() {
    let (mut one, mut other) = duplex(3);
    let read = tokio::spawn(async move {
      let mut all = String::new();
      other.read_to_string(&mut all).await.expect("text");
      all
    });
    let mut clock = Clock::default();
    let limit = Duration::from_secs(5);
    let sent = send(&mut one, &mut clock, limit, [b"", b"hello, ", b"world"]).await;
    sent.expect("sent");
    one.shutdown().await.expect("closed");
    assert_eq!(read.await.expect("read"), "hello, world");
  }

  #[tokio::test(start_paused = true)]
  async fn gives_up_when_nobody_reads() {
    let (mut one, _other) = duplex(3);
    let mut clock = Clock::default();
    let limit = Duration::from_secs(5);
    let sent = send(&mut one, &mut clock, limit, [b"hello", b"", b""]).await;
    let error = sent.expect_err("nobody reads");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
  }
}
