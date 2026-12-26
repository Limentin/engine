//! What the HTTP/3 library wants from a QUIC library. The adapter that comes with it ends the
//! process on states that it takes for impossible, and has no limit for the head of a request.

use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use h3::error::Code;
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf};
use quinn::{ConnectionError, ReadError, StoppedError, VarInt, WriteError};

/// What a client may send before the head of its request is complete, in bytes, and later before
/// the next piece of the body. The library itself would keep a megabyte for each request.
const MOST_AT_ONCE: u64 = 128 * 1024;
/// The largest piece, in bytes.
const PIECE: usize = 64 * 1024;

type Task<T> = Pin<Box<dyn Future<Output = T> + Send + Sync>>;
type Pair = (quinn::SendStream, quinn::RecvStream);
/// Ready once the client wants no more, or has everything.
pub type Stopped = Task<Result<Option<VarInt>, StoppedError>>;

/// What we know about one request below HTTP.
pub struct Line {
  /// What the client may still send.
  budget: AtomicU64,
  /// What the client hears when nobody finishes the answer. Zero: that it was all.
  code_on_drop: AtomicU64,
  /// Answers with a higher number go first.
  priority: AtomicI32,
}

impl Line {
  fn new() -> Self {
    Self {
      budget: AtomicU64::new(MOST_AT_ONCE),
      code_on_drop: AtomicU64::new(0),
      priority: AtomicI32::new(0),
    }
  }

  /// The last bytes were good for something.
  pub fn refill(&self) {
    self.budget.store(MOST_AT_ONCE, Ordering::Relaxed);
  }

  pub fn prefer(&self, priority: i32) {
    self.priority.store(priority, Ordering::Relaxed);
  }

  /// From here on, an answer without an end is an error, and not a short answer.
  pub fn has_to_finish(&self) {
    let code = Code::H3_INTERNAL_ERROR.value();
    self.code_on_drop.store(code, Ordering::Relaxed);
  }
}

/// A request that has just come in.
pub struct Fresh {
  pub line: Arc<Line>,
  pub stopped: Stopped,
  /// It came before the end of the handshake, so somebody may only be repeating it.
  pub is_early: bool,
}

/// How the requests of a connection get around the library.
#[derive(Clone, Default)]
pub struct Desk(Arc<Mutex<Inner>>);

#[derive(Default)]
struct Inner {
  fresh: Option<Fresh>,
  last: Option<u64>,
  /// The first request that we said we don't take.
  end: Option<u64>,
}

impl Desk {
  fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
    self.0.lock().unwrap_or_else(PoisonError::into_inner)
  }

  /// The request that the library has just accepted.
  pub fn take(&self) -> Option<Fresh> {
    self.lock().fresh.take()
  }

  /// No request after the next `more` ones is taken.
  pub fn close_after(&self, more: u64) {
    let mut inner = self.lock();
    // The ids of requests are 0, 4, 8 and so on.
    let end = inner.last.map_or(0, |last| last + 4 * more);
    inner.end = Some(inner.end.map_or(end, |before| before.min(end)));
  }
}

pub struct Transport {
  connection: quinn::Connection,
  desk: Desk,
  requests: Option<Task<Result<Pair, ConnectionError>>>,
  incoming: Option<Task<Result<quinn::RecvStream, ConnectionError>>>,
  opener: Opener,
}

impl Transport {
  pub fn new(connection: quinn::Connection, desk: Desk) -> Self {
    Self {
      opener: Opener::new(connection.clone()),
      connection,
      desk,
      requests: None,
      incoming: None,
    }
  }
}

impl quic::Connection<Bytes> for Transport {
  type RecvStream = Receiver;
  type OpenStreams = Opener;

  fn poll_accept_recv(
    &mut self,
    context: &mut Context<'_>,
  ) -> Poll<Result<Receiver, ConnectionErrorIncoming>> {
    let next = self.incoming.get_or_insert_with(|| {
      let connection = self.connection.clone();
      Box::pin(async move { connection.accept_uni().await })
    });
    let stream = ready!(next.as_mut().poll(context));
    self.incoming = None;
    Poll::Ready(stream.map_err(convert).and_then(|stream| {
      // These streams live as long as the connection, and what they say is small.
      Receiver::new(stream, None)
    }))
  }

  fn poll_accept_bidi(
    &mut self,
    context: &mut Context<'_>,
  ) -> Poll<Result<Both, ConnectionErrorIncoming>> {
    loop {
      let next = self.requests.get_or_insert_with(|| {
        let connection = self.connection.clone();
        Box::pin(async move { connection.accept_bi().await })
      });
      let accepted = ready!(next.as_mut().poll(context));
      self.requests = None;
      let (mut send, mut receive) = accepted.map_err(convert)?;
      let id = u64::from(VarInt::from(send.id()));
      let mut desk = self.desk.lock();
      if desk.end.is_some_and(|end| id >= end) {
        let code = var_int(Code::H3_REQUEST_REJECTED.value());
        let _ = send.reset(code);
        let _ = receive.stop(code);
        continue;
      }
      desk.last = Some(desk.last.map_or(id, |last| last.max(id)));
      let line = Arc::new(Line::new());
      desk.fresh = Some(Fresh {
        line: Arc::clone(&line),
        stopped: Box::pin(send.stopped()),
        is_early: receive.is_0rtt(),
      });
      drop(desk);
      return Poll::Ready(Ok(Both {
        send: Sender::new(send, Some(Arc::clone(&line)))?,
        receive: Receiver::new(receive, Some(line))?,
      }));
    }
  }

  fn opener(&self) -> Opener {
    Opener::new(self.connection.clone())
  }
}

impl quic::OpenStreams<Bytes> for Transport {
  type BidiStream = Both;
  type SendStream = Sender;

  fn poll_open_bidi(
    &mut self,
    context: &mut Context<'_>,
  ) -> Poll<Result<Both, StreamErrorIncoming>> {
    self.opener.poll_open_bidi(context)
  }

  fn poll_open_send(
    &mut self,
    context: &mut Context<'_>,
  ) -> Poll<Result<Sender, StreamErrorIncoming>> {
    self.opener.poll_open_send(context)
  }

  fn close(&mut self, code: Code, reason: &[u8]) {
    self.opener.close(code, reason);
  }
}

pub struct Opener {
  connection: quinn::Connection,
  both: Option<Task<Result<Pair, ConnectionError>>>,
  one: Option<Task<Result<quinn::SendStream, ConnectionError>>>,
}

impl Opener {
  fn new(connection: quinn::Connection) -> Self {
    Self {
      connection,
      both: None,
      one: None,
    }
  }
}

impl quic::OpenStreams<Bytes> for Opener {
  type BidiStream = Both;
  type SendStream = Sender;

  fn poll_open_bidi(
    &mut self,
    context: &mut Context<'_>,
  ) -> Poll<Result<Both, StreamErrorIncoming>> {
    let open = self.both.get_or_insert_with(|| {
      let connection = self.connection.clone();
      Box::pin(async move { connection.open_bi().await })
    });
    let opened = ready!(open.as_mut().poll(context));
    self.both = None;
    let both = opened.map_err(convert).and_then(|(send, receive)| {
      Ok(Both {
        send: Sender::new(send, None)?,
        receive: Receiver::new(receive, None)?,
      })
    });
    Poll::Ready(both.map_err(of_connection))
  }

  fn poll_open_send(
    &mut self,
    context: &mut Context<'_>,
  ) -> Poll<Result<Sender, StreamErrorIncoming>> {
    let open = self.one.get_or_insert_with(|| {
      let connection = self.connection.clone();
      Box::pin(async move { connection.open_uni().await })
    });
    let opened = ready!(open.as_mut().poll(context));
    self.one = None;
    let sender = opened
      .map_err(convert)
      .and_then(|send| Sender::new(send, None));
    Poll::Ready(sender.map_err(of_connection))
  }

  fn close(&mut self, code: Code, reason: &[u8]) {
    self.connection.close(var_int(code.value()), reason);
  }
}

/// A stream in both directions.
pub struct Both {
  send: Sender,
  receive: Receiver,
}

impl quic::BidiStream<Bytes> for Both {
  type SendStream = Sender;
  type RecvStream = Receiver;

  fn split(self) -> (Sender, Receiver) {
    (self.send, self.receive)
  }
}

impl quic::RecvStream for Both {
  type Buf = Bytes;

  fn poll_data(
    &mut self,
    context: &mut Context<'_>,
  ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
    self.receive.poll_data(context)
  }

  fn stop_sending(&mut self, code: u64) {
    self.receive.stop_sending(code);
  }

  fn recv_id(&self) -> StreamId {
    self.receive.recv_id()
  }
}

impl quic::SendStream<Bytes> for Both {
  fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
    self.send.poll_ready(context)
  }

  fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
    self.send.send_data(data)
  }

  fn poll_finish(&mut self, context: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
    self.send.poll_finish(context)
  }

  fn reset(&mut self, code: u64) {
    self.send.reset(code);
  }

  fn send_id(&self) -> StreamId {
    self.send.send_id()
  }
}

pub struct Receiver {
  stream: quinn::RecvStream,
  id: StreamId,
  line: Option<Arc<Line>>,
  is_over: bool,
}

impl Receiver {
  fn new(
    stream: quinn::RecvStream,
    line: Option<Arc<Line>>,
  ) -> Result<Self, ConnectionErrorIncoming> {
    let id = stream_id(stream.id())?;
    Ok(Self {
      stream,
      id,
      line,
      is_over: false,
    })
  }
}

impl quic::RecvStream for Receiver {
  type Buf = Bytes;

  fn poll_data(
    &mut self,
    context: &mut Context<'_>,
  ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
    if let Some(line) = &self.line
      && line.budget.load(Ordering::Relaxed) == 0
    {
      let code = Code::H3_EXCESSIVE_LOAD.value();
      line.code_on_drop.store(code, Ordering::Relaxed);
      return Poll::Ready(Err(StreamErrorIncoming::Unknown(
        "it sends too much before the head of its request is complete".into(),
      )));
    }
    // It keeps nothing between two calls, so a new one each time loses nothing.
    let piece = ready!(pin!(self.stream.read_chunk(PIECE, true)).poll(context));
    let piece = piece.map_err(|error| {
      self.is_over = true;
      match error {
        ReadError::Reset(code) => StreamErrorIncoming::StreamTerminated {
          error_code: code.into_inner(),
        },
        ReadError::ConnectionLost(error) => of_connection(convert(error)),
        other => StreamErrorIncoming::Unknown(Box::new(other)),
      }
    })?;
    let Some(piece) = piece else {
      self.is_over = true;
      return Poll::Ready(Ok(None));
    };
    if let Some(line) = &self.line {
      let length = u64::try_from(piece.bytes.len()).unwrap_or(u64::MAX);
      let left = line.budget.load(Ordering::Relaxed).saturating_sub(length);
      line.budget.store(left, Ordering::Relaxed);
    }
    Poll::Ready(Ok(Some(piece.bytes)))
  }

  fn stop_sending(&mut self, code: u64) {
    self.is_over = true;
    let _ = self.stream.stop(var_int(code));
  }

  fn recv_id(&self) -> StreamId {
    self.id
  }
}

impl Drop for Receiver {
  fn drop(&mut self) {
    if !self.is_over {
      // The answer is complete without the rest (RFC 9114, section 4.1).
      let _ = self.stream.stop(var_int(Code::H3_NO_ERROR.value()));
    }
  }
}

pub struct Sender {
  stream: quinn::SendStream,
  id: StreamId,
  writing: Option<WriteBuf<Bytes>>,
  line: Option<Arc<Line>>,
  is_over: bool,
}

impl Sender {
  fn new(
    stream: quinn::SendStream,
    line: Option<Arc<Line>>,
  ) -> Result<Self, ConnectionErrorIncoming> {
    let id = stream_id(stream.id())?;
    Ok(Self {
      stream,
      id,
      writing: None,
      line,
      is_over: false,
    })
  }
}

impl quic::SendStream<Bytes> for Sender {
  fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
    while let Some(data) = self.writing.as_mut().filter(|data| data.has_remaining()) {
      let written = ready!(Pin::new(&mut self.stream).poll_write(context, data.chunk()));
      let written = written.map_err(|error| match error {
        WriteError::Stopped(code) => StreamErrorIncoming::StreamTerminated {
          error_code: code.into_inner(),
        },
        WriteError::ConnectionLost(error) => of_connection(convert(error)),
        other => StreamErrorIncoming::Unknown(Box::new(other)),
      })?;
      data.advance(written);
    }
    self.writing = None;
    Poll::Ready(Ok(()))
  }

  fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
    if self.writing.is_some() {
      let text = "two pieces at the same time".to_owned();
      return Err(of_connection(ConnectionErrorIncoming::InternalError(text)));
    }
    if let Some(line) = &self.line {
      let priority = line.priority.swap(0, Ordering::Relaxed);
      if priority != 0 {
        let _ = self.stream.set_priority(priority);
      }
    }
    self.writing = Some(data.into());
    Ok(())
  }

  fn poll_finish(&mut self, context: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
    ready!(self.poll_ready(context))?;
    self.is_over = true;
    let finished = self.stream.finish();
    Poll::Ready(finished.map_err(|error| StreamErrorIncoming::Unknown(Box::new(error))))
  }

  fn reset(&mut self, code: u64) {
    self.is_over = true;
    let _ = self.stream.reset(var_int(code));
  }

  fn send_id(&self) -> StreamId {
    self.id
  }
}

impl Drop for Sender {
  fn drop(&mut self) {
    // The QUIC library takes a stream that is dropped for one that is complete.
    if let Some(line) = self.line.as_ref().filter(|_| !self.is_over) {
      let code = line.code_on_drop.load(Ordering::Relaxed);
      if code != 0 {
        let _ = self.stream.reset(var_int(code));
      }
    }
  }
}

pub fn var_int(code: u64) -> VarInt {
  VarInt::from_u64(code).unwrap_or(VarInt::MAX)
}

fn stream_id(id: quinn::StreamId) -> Result<StreamId, ConnectionErrorIncoming> {
  StreamId::try_from(u64::from(VarInt::from(id)))
    .map_err(|_| ConnectionErrorIncoming::InternalError("a stream without an id".to_owned()))
}

fn of_connection(error: ConnectionErrorIncoming) -> StreamErrorIncoming {
  StreamErrorIncoming::ConnectionErrorIncoming {
    connection_error: error,
  }
}

fn convert(error: ConnectionError) -> ConnectionErrorIncoming {
  match error {
    ConnectionError::ApplicationClosed(close) => ConnectionErrorIncoming::ApplicationClose {
      error_code: close.error_code.into_inner(),
    },
    ConnectionError::ConnectionClosed(close) => ConnectionErrorIncoming::ConnectionClosed {
      error_code: close.error_code.into(),
    },
    ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
    other => ConnectionErrorIncoming::Undefined(Arc::new(other)),
  }
}
