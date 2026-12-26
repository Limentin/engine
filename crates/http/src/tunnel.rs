use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use tokio::io::{
  AsyncRead, AsyncWriteExt, DuplexStream, ReadBuf, ReadHalf, WriteHalf, duplex, split,
};

use crate::Body;

/// What may be on its way in each direction, in bytes.
const ROOM: usize = 64 * 1024;
const PIECE: usize = 16 * 1024;

/// Makes one stream of bytes out of what a client sends and the answer that it gets.
#[must_use]
pub fn tunnel(from_client: Body) -> (DuplexStream, Body) {
  let (ours, theirs) = duplex(ROOM);
  let (reader, writer) = split(theirs);
  tokio::spawn(fill(from_client, writer));
  (ours, Reading(reader).boxed_unsync())
}

async fn fill(mut body: Body, mut writer: WriteHalf<DuplexStream>) {
  while let Some(Ok(frame)) = body.frame().await {
    if let Ok(data) = frame.into_data()
      && writer.write_all(&data).await.is_err()
    {
      return;
    }
  }
  let _ = writer.shutdown().await;
}

struct Reading(ReadHalf<DuplexStream>);

impl HttpBody for Reading {
  type Data = Bytes;
  type Error = Box<dyn std::error::Error + Send + Sync>;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    context: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
    let mut piece = vec![0; PIECE];
    let mut buffer = ReadBuf::new(&mut piece);
    let read: io::Result<()> = ready!(Pin::new(&mut self.0).poll_read(context, &mut buffer));
    if let Err(error) = read {
      return Poll::Ready(Some(Err(error.into())));
    }
    let count = buffer.filled().len();
    if count == 0 {
      return Poll::Ready(None);
    }
    piece.truncate(count);
    Poll::Ready(Some(Ok(Frame::data(piece.into()))))
  }
}

#[cfg(test)]
mod tests {
  use tokio::io::AsyncReadExt;

  use super::*;
  use crate::full;

  #[tokio::test]
  async fn carries_bytes_both_ways_until_each_side_ends() {
    let (mut stream, mut answer) = tunnel(full("from the client"));
    let mut text = String::new();
    stream.read_to_string(&mut text).await.expect("a text");
    assert_eq!(text, "from the client");
    stream.write_all(b"to the client").await.expect("room");
    let frame = answer.frame().await.expect("a frame").expect("no error");
    assert_eq!(&frame.into_data().expect("data")[..], b"to the client");
    drop(stream);
    assert!(answer.frame().await.is_none());
  }
}
