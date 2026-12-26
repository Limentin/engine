use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A stream whose first bytes were already read, and come again.
pub struct Rewind<S> {
  head: Bytes,
  stream: S,
}

impl<S> Rewind<S> {
  pub fn new(head: Vec<u8>, stream: S) -> Self {
    Self {
      head: head.into(),
      stream,
    }
  }
}

impl<S: AsyncRead + Unpin> AsyncRead for Rewind<S> {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buffer: &mut ReadBuf<'_>,
  ) -> Poll<io::Result<()>> {
    if self.head.is_empty() {
      return Pin::new(&mut self.stream).poll_read(cx, buffer);
    }
    let count = self.head.len().min(buffer.remaining());
    buffer.put_slice(self.head.get(..count).unwrap_or_default());
    self.head.advance(count);
    if self.head.is_empty() {
      // It may live long, and its first bytes are of no use any more.
      self.head = Bytes::new();
    }
    Poll::Ready(Ok(()))
  }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Rewind<S> {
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
  use tokio::io::AsyncReadExt;

  use super::*;

  #[tokio::test]
  async fn the_first_bytes_come_again_before_the_others() {
    let mut stream = Rewind::new(b"hello ".to_vec(), &b"world"[..]);
    let mut start = [0; 3];
    stream.read_exact(&mut start).await.expect("a start");
    let mut rest = String::new();
    stream.read_to_string(&mut rest).await.expect("the rest");
    assert_eq!((&start, rest.as_str()), (b"hel", "lo world"));
  }
}
