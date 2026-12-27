//! Bytes that come in pieces, as from a network.

use std::cell::RefCell;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::{Builder, Runtime};

/// The other side of a connection: says these bytes, so many at a time, and hangs up. Whatever it
/// is told, it takes.
pub struct Stranger<'a> {
  pub says: &'a [u8],
  pub at_a_time: usize,
  pub heard: Vec<u8>,
}

impl<'a> Stranger<'a> {
  pub fn new(says: &'a [u8], at_a_time: u8) -> Self {
    Self {
      says,
      at_a_time: usize::from(at_a_time).max(1),
      heard: Vec::new(),
    }
  }
}

impl AsyncRead for Stranger<'_> {
  fn poll_read(
    mut self: Pin<&mut Self>,
    _: &mut Context<'_>,
    to: &mut ReadBuf<'_>,
  ) -> Poll<io::Result<()>> {
    let count = self.at_a_time.min(to.remaining()).min(self.says.len());
    let (now, later) = self.says.split_at(count);
    to.put_slice(now);
    self.says = later;
    Poll::Ready(Ok(()))
  }
}

impl AsyncWrite for Stranger<'_> {
  fn poll_write(
    mut self: Pin<&mut Self>,
    _: &mut Context<'_>,
    bytes: &[u8],
  ) -> Poll<io::Result<usize>> {
    self.heard.extend_from_slice(bytes);
    Poll::Ready(Ok(bytes.len()))
  }

  fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }

  fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }
}

thread_local! {
  /// Its clock jumps instead of waiting.
  static RUNTIME: RefCell<Runtime> = RefCell::new(
    Builder::new_current_thread()
      .enable_time()
      .start_paused(true)
      .build()
      .expect("a runtime"),
  );
}

pub fn wait<T>(future: impl Future<Output = T>) -> T {
  RUNTIME.with_borrow(|runtime| runtime.block_on(future))
}

/// The first two bytes say how something is cut, the rest is the input.
pub fn cut(bytes: &[u8]) -> Option<(u8, u8, &[u8])> {
  let (first, rest) = bytes.split_first()?;
  let (second, rest) = rest.split_first()?;
  Some((*first, *second, rest))
}

/// Two inputs, with the length of the first in front.
pub fn two(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
  let (high, low, rest) = cut(bytes)?;
  rest.split_at_checked(usize::from(u16::from_be_bytes([high, low])).min(rest.len()))
}
