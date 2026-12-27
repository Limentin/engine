//! The way back to a client. Rules, servers and logs are the same for every protocol, and only this is
//! different.

use std::any::Any;
use std::io;
use std::mem::MaybeUninit;
use std::ops::Range;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Version, header};
use limentin_files::OpenFile;
use limentin_message::ToClient;
use limentin_workers::Buffer;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::answer::{Framing, Head, with_date};
use crate::disk;
use crate::io::{Clock, send};

/// What a client may send while it waits for an answer, before we stop to look.
const EARLY: usize = 256;
/// Pieces up to this size are copied behind what comes before them, which is cheaper than to hand
/// them to the system one by one.
const SMALL: usize = 4 * 1024;

pub trait Way: Send + Sized {
  /// The version of the protocol, as the logs have it.
  const VERSION: &'static str;

  /// Says how the answer begins. What it leaves in `out` belongs in front of the body.
  fn begin(
    &mut self,
    head: &Head<'_>,
    framing: Framing,
    has_date: bool,
    out: &mut Buffer,
  ) -> io::Result<()>;

  /// Sends what is in `out` and a piece of the body. A client that takes nothing for `limit` is
  /// given up.
  fn send(
    &mut self,
    clock: &mut Clock,
    limit: Duration,
    out: &mut Buffer,
    data: &[u8],
    is_last: bool,
  ) -> impl Future<Output = io::Result<()>> + Send;

  /// The same for the first `length` bytes of a buffer. It is empty afterwards.
  fn send_from(
    &mut self,
    clock: &mut Clock,
    limit: Duration,
    out: &mut Buffer,
    buffer: &mut Buffer,
    length: usize,
    is_last: bool,
  ) -> impl Future<Output = io::Result<()>> + Send {
    async move {
      let data = buffer.bytes().get(..length).unwrap_or_default();
      self.send(clock, limit, out, data, is_last).await?;
      buffer.used(usize::MAX);
      Ok(())
    }
  }

  /// The same for bytes that somebody else has too.
  fn send_bytes(
    &mut self,
    clock: &mut Clock,
    limit: Duration,
    out: &mut Buffer,
    bytes: Bytes,
    is_last: bool,
  ) -> impl Future<Output = io::Result<()>> + Send {
    async move { self.send(clock, limit, out, &bytes, is_last).await }
  }

  /// The same for a part of a file.
  fn send_file(
    &mut self,
    clock: &mut Clock,
    limit: Duration,
    out: &mut Buffer,
    file: &Arc<OpenFile>,
    part: Range<u64>,
    is_last: bool,
  ) -> impl Future<Output = io::Result<()>> + Send {
    disk::copy(self, clock, limit, out, file, part, is_last)
  }

  /// Ready when nobody waits for the answer any more.
  fn poll_left(&mut self, cx: &mut Context<'_>) -> Poll<()>;

  /// The client shall go after this answer, because it asks for too much.
  fn end(&mut self) {}
}

/// HTTP/1: a connection has one request at a time.
pub struct Alone<'a, S> {
  pub stream: &'a mut S,
  /// What the client sent before it had its answer.
  pub early: &'a mut Vec<u8>,
  /// Whether we look if it is still there.
  pub is_watched: bool,
  /// Whether it gets no other answer on its connection.
  pub is_last: bool,
  pub is_chunked: bool,
}

impl<S> Way for Alone<'_, S>
where
  S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
  const VERSION: &'static str = "1.1";

  fn begin(
    &mut self,
    head: &Head<'_>,
    framing: Framing,
    has_date: bool,
    out: &mut Buffer,
  ) -> io::Result<()> {
    self.is_chunked = framing == Framing::Unknown;
    head.write(framing, has_date, self.is_last, out);
    Ok(())
  }

  async fn send(
    &mut self,
    clock: &mut Clock,
    limit: Duration,
    out: &mut Buffer,
    data: &[u8],
    is_last: bool,
  ) -> io::Result<()> {
    let mut end: &[u8] = b"";
    if self.is_chunked {
      if !data.is_empty() {
        out.add(format!("{:x}\r\n", data.len()).as_bytes());
      }
      end = match (data.is_empty(), is_last) {
        (false, false) => b"\r\n",
        (false, true) => b"\r\n0\r\n\r\n",
        (true, true) => b"0\r\n\r\n",
        (true, false) => b"",
      };
    }
    if data.len() <= SMALL {
      out.add(data);
      out.add(end);
      send(self.stream, clock, limit, [out.bytes(), &[], &[]]).await?;
    } else {
      send(self.stream, clock, limit, [out.bytes(), data, end]).await?;
    }
    out.used(usize::MAX);
    Ok(())
  }

  async fn send_file(
    &mut self,
    clock: &mut Clock,
    limit: Duration,
    out: &mut Buffer,
    file: &Arc<OpenFile>,
    mut part: Range<u64>,
    is_last: bool,
  ) -> io::Result<()> {
    // With TLS, the bytes have to pass through here.
    let stream: &dyn Any = &*self.stream;
    if let Some(socket) = stream.downcast_ref::<TcpStream>()
      && !file.is_small()
    {
      disk::hand_over(socket, clock, limit, out, file, &mut part).await?;
      if part.is_empty() {
        return Ok(());
      }
    }
    disk::copy(self, clock, limit, out, file, part, is_last).await
  }

  fn poll_left(&mut self, cx: &mut Context<'_>) -> Poll<()> {
    if self.is_watched {
      let mut bytes = [const { MaybeUninit::uninit() }; EARLY];
      let mut bytes = ReadBuf::uninit(&mut bytes);
      if let Poll::Ready(result) = Pin::new(&mut *self.stream).poll_read(cx, &mut bytes) {
        if result.is_err() || bytes.filled().is_empty() {
          return Poll::Ready(());
        }
        // Its next request. It has to wait.
        self.early.extend_from_slice(bytes.filled());
        self.is_watched = false;
      }
    }
    Poll::Pending
  }

  fn end(&mut self) {
    self.is_last = true;
  }
}

/// HTTP/2 and HTTP/3: a connection has many requests at the same time.
pub struct Among<T> {
  pub stream: T,
  /// There is no body, and nothing more to say.
  pub is_over: bool,
}

impl<T: ToClient> Way for Among<T> {
  const VERSION: &'static str = match T::VERSION {
    Version::HTTP_3 => "3",
    _ => "2",
  };

  fn begin(
    &mut self,
    head: &Head<'_>,
    framing: Framing,
    has_date: bool,
    _: &mut Buffer,
  ) -> io::Result<()> {
    self.is_over = framing == Framing::Nothing;
    let length = match framing {
      Framing::Length(length) => Some(length.to_string()),
      _ => None,
    };
    let length = length.as_ref();
    let length = length.map(|text| (header::CONTENT_LENGTH.as_str(), text.as_bytes()));
    with_date(|date| {
      let date = (!has_date).then_some((header::DATE.as_str(), date.as_bytes()));
      let fields = head.fields().chain(length).chain(date);
      self.stream.head(head.status.as_u16(), fields, self.is_over)
    })
  }

  async fn send(
    &mut self,
    clock: &mut Clock,
    limit: Duration,
    _: &mut Buffer,
    data: &[u8],
    is_last: bool,
  ) -> io::Result<()> {
    let mut left = if self.is_over { &[] } else { data };
    loop {
      let stream = &mut self.stream;
      let sent = clock.within(limit, |cx| stream.poll_data(cx, left, is_last));
      let sent = sent.await.ok_or(io::ErrorKind::TimedOut)??;
      left = left.get(sent..).unwrap_or_default();
      if left.is_empty() {
        return Ok(());
      }
    }
  }

  async fn send_from(
    &mut self,
    clock: &mut Clock,
    limit: Duration,
    out: &mut Buffer,
    buffer: &mut Buffer,
    length: usize,
    is_last: bool,
  ) -> io::Result<()> {
    if !T::KEEPS || length <= SMALL {
      let data = buffer.bytes().get(..length).unwrap_or_default();
      self.send(clock, limit, out, data, is_last).await?;
      buffer.used(usize::MAX);
      return Ok(());
    }
    let bytes = Bytes::from_owner(buffer.split_off(length));
    self.send_bytes(clock, limit, out, bytes, is_last).await
  }

  async fn send_bytes(
    &mut self,
    clock: &mut Clock,
    limit: Duration,
    out: &mut Buffer,
    mut bytes: Bytes,
    is_last: bool,
  ) -> io::Result<()> {
    if !T::KEEPS || bytes.len() <= SMALL {
      return self.send(clock, limit, out, &bytes, is_last).await;
    }
    while !bytes.is_empty() {
      let stream = &mut self.stream;
      let sent = clock.within(limit, |cx| stream.poll_bytes(cx, &mut bytes, is_last));
      sent.await.ok_or(io::ErrorKind::TimedOut)??;
    }
    Ok(())
  }

  fn poll_left(&mut self, cx: &mut Context<'_>) -> Poll<()> {
    self.stream.poll_left(cx)
  }
}
