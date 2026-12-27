//! The way back to the client of one request.

use std::io;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes, BytesMut};
use h3::error::Code;
use http::{HeaderMap, Version};
use http_body::{Frame, SizeHint};
use limentin_message::{BoxError, ToClient};
use quinn::SendStream;

use crate::qpack;
use crate::reading::{Broken, Incoming, Piece};
use crate::requests::{DATA, HEADERS, Shared};
use crate::transport::{Stopped, var_int};
use crate::varint;

/// What becomes one frame, in bytes.
const LONGEST: usize = 64 * 1024;
/// Pieces up to this size are copied behind what comes before them.
const SMALL: usize = 4 * 1024;

/// One request. Dropping it before the answer is over ends it without one.
pub struct Stream {
  /// Nothing once the answer is complete.
  send: Option<SendStream>,
  /// Nothing once somebody has the body.
  incoming: Option<Incoming>,
  shared: Arc<Shared>,
  /// Heads that go with the next piece.
  heads: BytesMut,
  /// What QUIC hasn't taken yet, and how much of the last piece is in it.
  waiting: [Bytes; 2],
  taken: usize,
  stopped: Option<Stopped>,
  /// The client doesn't want the answer any more, or did something wrong.
  pub(crate) has_left: bool,
}

impl Drop for Stream {
  fn drop(&mut self) {
    // The QUIC library takes a stream that is dropped for one that is complete.
    if let Some(send) = self.send.take() {
      self.shared.break_off(send);
    }
    if self.has_left {
      self.shared.gave_up();
    }
  }
}

fn gone() -> io::Error {
  io::ErrorKind::ConnectionReset.into()
}

impl Stream {
  pub(crate) fn new(send: SendStream, incoming: Incoming, shared: Arc<Shared>) -> Self {
    Self {
      send: Some(send),
      incoming: Some(incoming),
      shared,
      heads: BytesMut::new(),
      waiting: Default::default(),
      taken: 0,
      stopped: None,
      has_left: false,
    }
  }

  fn reset(&mut self, code: Code) {
    if let Some(mut send) = self.send.take() {
      let _ = send.reset(var_int(code.value()));
    }
  }

  /// Ends the request in both directions.
  pub(crate) fn end(&mut self, code: Code) {
    self.has_left = true;
    if let Some(incoming) = &mut self.incoming {
      incoming.stop(code);
    }
    self.reset(code);
  }

  /// Ends the whole connection.
  pub(crate) fn close(&self, code: Code) {
    self.shared.close(code);
  }

  /// Answers with a higher number go first.
  pub(crate) fn prefer(&self, priority: i32) {
    if let Some(send) = &self.send {
      let _ = send.set_priority(priority);
    }
  }

  pub(crate) fn expect_length(&mut self, length: Option<u64>) {
    if let Some(incoming) = &mut self.incoming {
      incoming.expect_length(length);
    }
  }

  pub(crate) fn poll_start(&mut self, cx: &mut Context<'_>) -> Poll<()> {
    match &mut self.incoming {
      Some(incoming) => incoming.poll_start(cx),
      None => Poll::Ready(()),
    }
  }

  /// The answer is complete.
  fn finish(&mut self) -> io::Result<()> {
    if let Some(mut send) = self.send.take() {
      send.finish().map_err(io::Error::other)?;
      self.shared.keep(send);
    }
    Ok(())
  }

  fn put_head(&mut self, block: &[u8]) {
    varint::put(&mut self.heads, HEADERS);
    varint::put(&mut self.heads, block.len() as u64);
    self.heads.extend_from_slice(block);
  }

  /// Hands to QUIC what waits.
  fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let send = self.send.as_mut().ok_or_else(gone)?;
    while self.waiting.iter().any(|piece| !piece.is_empty()) {
      // It takes what it has room for off the front, and keeps nothing between two calls.
      let written = ready!(pin!(send.write_chunks(&mut self.waiting)).poll(cx));
      written.map_err(|error| {
        self.has_left = true;
        io::Error::other(error)
      })?;
    }
    Poll::Ready(Ok(()))
  }
}

fn put_field(name: &str, value: &[u8], to: &mut Vec<u8>) {
  if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
    qpack::write_field(name.to_ascii_lowercase().as_bytes(), value, to);
  } else {
    qpack::write_field(name.as_bytes(), value, to);
  }
}

impl ToClient for Stream {
  const VERSION: Version = Version::HTTP_3;
  const KEEPS: bool = true;
  type Body = Body;

  fn body(&mut self) -> Body {
    Body {
      incoming: self.incoming.take(),
      shared: Arc::clone(&self.shared),
    }
  }

  fn poll_whole(&mut self, cx: &mut Context<'_>, most: usize) -> Poll<Option<BytesMut>> {
    match &mut self.incoming {
      Some(incoming) => incoming.poll_whole(cx, most),
      None => Poll::Ready(None),
    }
  }

  fn poll_left(&mut self, cx: &mut Context<'_>) -> Poll<()> {
    let Some(send) = &self.send else {
      return Poll::Ready(());
    };
    let stopped = self.stopped.get_or_insert_with(|| Box::pin(send.stopped()));
    let left = stopped.as_mut().poll(cx).map(drop);
    self.has_left |= left.is_ready();
    left
  }

  fn head<'a>(
    &mut self,
    status: u16,
    fields: impl Iterator<Item = (&'a str, &'a [u8])>,
    _: bool,
  ) -> io::Result<()> {
    let mut block = Vec::with_capacity(512);
    qpack::begin(&mut block);
    qpack::write_status(status, &mut block);
    for (name, value) in fields {
      put_field(name, value, &mut block);
    }
    self.put_head(&block);
    if status < 200 {
      // Nobody knows when the next piece comes.
      self.waiting = [self.heads.split().freeze(), Bytes::new()];
      let mut cx = Context::from_waker(std::task::Waker::noop());
      if let Poll::Ready(sent) = self.poll_flush(&mut cx) {
        return sent;
      }
    }
    Ok(())
  }

  fn poll_data(
    &mut self,
    cx: &mut Context<'_>,
    data: &[u8],
    is_last: bool,
  ) -> Poll<io::Result<usize>> {
    ready!(self.poll_flush(cx))?;
    if self.taken == 0 {
      let piece = data.get(..data.len().min(LONGEST)).unwrap_or_default();
      let mut all = std::mem::take(&mut self.heads);
      if !piece.is_empty() {
        all.reserve(piece.len() + 9);
        varint::put(&mut all, DATA);
        varint::put(&mut all, piece.len() as u64);
        all.extend_from_slice(piece);
      }
      (self.waiting, self.taken) = ([all.freeze(), Bytes::new()], piece.len());
      ready!(self.poll_flush(cx))?;
    }
    let taken = std::mem::take(&mut self.taken);
    if is_last && taken == data.len() {
      self.finish()?;
    }
    Poll::Ready(Ok(taken))
  }

  fn poll_bytes(
    &mut self,
    cx: &mut Context<'_>,
    data: &mut Bytes,
    is_last: bool,
  ) -> Poll<io::Result<()>> {
    if data.len() <= SMALL {
      let sent = ready!(self.poll_data(cx, data, is_last))?;
      data.advance(sent.min(data.len()));
      return Poll::Ready(Ok(()));
    }
    ready!(self.poll_flush(cx))?;
    if self.taken == 0 {
      varint::put(&mut self.heads, DATA);
      varint::put(&mut self.heads, data.len() as u64);
      self.waiting = [std::mem::take(&mut self.heads).freeze(), data.clone()];
      self.taken = data.len();
      ready!(self.poll_flush(cx))?;
    }
    self.taken = 0;
    data.clear();
    if is_last {
      self.finish()?;
    }
    Poll::Ready(Ok(()))
  }

  fn trailers(&mut self, trailers: &HeaderMap) -> io::Result<()> {
    let mut block = Vec::new();
    qpack::begin(&mut block);
    for (name, value) in trailers {
      qpack::write_field(name.as_str().as_bytes(), value.as_bytes(), &mut block);
    }
    self.put_head(&block);
    Ok(())
  }

  fn refuse(&mut self) {
    self.reset(Code::H3_REQUEST_REJECTED);
  }
}

/// What the client sends after the head of its request.
pub struct Body {
  incoming: Option<Incoming>,
  shared: Arc<Shared>,
}

impl Body {
  fn break_off(&mut self, broken: Broken) -> BoxError {
    if let Some(mut incoming) = self.incoming.take() {
      match broken {
        Broken::Connection(code) => self.shared.close(code),
        Broken::Request(code) => incoming.stop(code),
        Broken::Off => {}
      }
    }
    "the client broke off its request".into()
  }
}

impl http_body::Body for Body {
  type Data = Bytes;
  type Error = BoxError;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
    let Some(incoming) = &mut self.incoming else {
      return Poll::Ready(None);
    };
    Poll::Ready(match ready!(incoming.poll_piece(cx)) {
      Ok(piece) => piece.map(|piece| {
        Ok(match piece {
          Piece::Data(data) => Frame::data(data),
          Piece::Trailers(trailers) => Frame::trailers(trailers),
        })
      }),
      Err(broken) => Some(Err(self.break_off(broken))),
    })
  }

  fn is_end_stream(&self) -> bool {
    self.incoming.as_ref().is_none_or(Incoming::is_over)
  }

  fn size_hint(&self) -> SizeHint {
    let length = self.incoming.as_ref().map(Incoming::length);
    match length {
      Some(Some(length)) => SizeHint::with_exact(length),
      Some(None) => SizeHint::default(),
      None => SizeHint::with_exact(0),
    }
  }
}
