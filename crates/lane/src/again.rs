//! A connection of which some bytes were read already.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Gives those bytes once more, and then what follows them.
pub struct Again<S> {
  first: Vec<u8>,
  read: usize,
  stream: S,
}

impl<S> Again<S> {
  #[must_use]
  pub fn new(first: Vec<u8>, stream: S) -> Self {
    Self {
      first,
      read: 0,
      stream,
    }
  }

  /// The bytes that come once more.
  #[must_use]
  pub fn first(&self) -> &[u8] {
    self.first.get(self.read..).unwrap_or_default()
  }

  /// The same with something around the connection.
  #[must_use]
  pub fn map<T>(self, wrap: impl FnOnce(S) -> T) -> Again<T> {
    Again {
      first: self.first,
      read: self.read,
      stream: wrap(self.stream),
    }
  }
}

impl<S: AsyncRead + Unpin> AsyncRead for Again<S> {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buffer: &mut ReadBuf<'_>,
  ) -> Poll<io::Result<()>> {
    let first = self.first();
    if first.is_empty() {
      return Pin::new(&mut self.stream).poll_read(cx, buffer);
    }
    let count = first.len().min(buffer.remaining());
    buffer.put_slice(first.get(..count).unwrap_or_default());
    self.read += count;
    if self.read == self.first.len() {
      (self.first, self.read) = (Vec::new(), 0);
    }
    Poll::Ready(Ok(()))
  }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Again<S> {
  fn poll_write(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    bytes: &[u8],
  ) -> Poll<io::Result<usize>> {
    Pin::new(&mut self.stream).poll_write(cx, bytes)
  }

  fn poll_write_vectored(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    pieces: &[io::IoSlice<'_>],
  ) -> Poll<io::Result<usize>> {
    Pin::new(&mut self.stream).poll_write_vectored(cx, pieces)
  }

  fn is_write_vectored(&self) -> bool {
    self.stream.is_write_vectored()
  }

  fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.stream).poll_flush(cx)
  }

  fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.stream).poll_shutdown(cx)
  }
}

#[cfg(test)]
mod tests {
  use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

  use super::*;

  #[tokio::test]
  async fn gives_the_first_bytes_once_and_then_the_others() {
    let (mut one, other) = duplex(100);
    one.write_all(b" world").await.expect("written");
    drop(one);
    let mut again = Again::new(b"hello".to_vec(), other);
    assert_eq!(again.first(), b"hello");
    let mut start = [0; 2];
    again.read_exact(&mut start).await.expect("two bytes");
    let mut rest = String::new();
    again.read_to_string(&mut rest).await.expect("the rest");
    assert_eq!((&start, rest.as_str()), (b"he", "llo world"));
  }
}
