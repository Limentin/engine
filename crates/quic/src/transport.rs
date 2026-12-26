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
use tokio::task::JoinSet;

use crate::peek::{SETTINGS, Seen, Start, add_settings, look};
use crate::session::{Came, Reader, Sessions, Writer};

/// What a client may send before the head of its request is complete, in bytes, and later before
/// the next piece of the body. The library itself would keep a megabyte for each request.
const MOST_AT_ONCE: u64 = 128 * 1024;
/// The most packets that become one piece.
const PACKETS_IN_PIECE: usize = 32;

/// An answer can be complete without the rest of its request (RFC 9114, section 4.1).
const UNREAD: Code = Code::H3_NO_ERROR;
/// Ends a request of ours that nobody waits for any more.
const CANCELLED: Code = Code::H3_REQUEST_CANCELLED;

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
  pub id: u64,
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
  sessions: Option<Sessions>,
  /// Streams that haven't said yet what they are. There are only as many as the other end may open.
  looking_one_way: Vec<Looking>,
  looking_both_ways: Vec<Looking>,
  /// The other direction of the latter.
  waiting: Vec<quinn::SendStream>,
  _tasks: JoinSet<()>,
}

type Looking = Pin<Box<dyn Future<Output = Seen> + Send>>;

fn first_ready(all: &mut [Looking], context: &mut Context<'_>) -> Option<(usize, Seen)> {
  let mut all = all.iter_mut().enumerate();
  all.find_map(|(index, one)| match one.as_mut().poll(context) {
    Poll::Ready(seen) => Some((index, seen)),
    Poll::Pending => None,
  })
}

impl Transport {
  /// With `sessions`, their streams and datagrams go there. `with_streams` tells the other end that
  /// it can use both.
  pub fn new(
    connection: quinn::Connection,
    desk: Desk,
    sessions: Option<Sessions>,
    with_streams: bool,
  ) -> Self {
    let mut tasks = JoinSet::new();
    if let Some(sessions) = sessions.clone() {
      tasks.spawn(sessions.take_datagrams());
    }
    let settings = if with_streams { &SETTINGS[..] } else { &[] };
    Self {
      opener: Opener::new(connection.clone(), settings),
      connection,
      desk,
      requests: None,
      incoming: None,
      sessions,
      looking_one_way: Vec::new(),
      looking_both_ways: Vec::new(),
      waiting: Vec::new(),
      _tasks: tasks,
    }
  }

  /// The same for our own connections, on which the library doesn't expect streams both ways.
  pub fn to_server(connection: quinn::Connection, sessions: Option<Sessions>) -> Self {
    let mut transport = Self::new(
      connection.clone(),
      Desk::default(),
      sessions.clone(),
      sessions.is_some(),
    );
    if let Some(sessions) = sessions {
      transport._tasks.spawn(sessions.take_streams());
    }
    transport
  }

  /// Gives a stream of a session to it, and returns all others.
  fn sort(&self, seen: Seen, send: Option<&mut Option<quinn::SendStream>>) -> Option<Seen> {
    let sessions = self.sessions.as_ref()?;
    match seen.start {
      Start::Session(id) => {
        let writer = send.and_then(Option::take).map(Writer::new);
        let reader = Reader::new(seen.first, seen.stream);
        sessions.stream_came(id, Came { reader, writer });
        None
      }
      Start::Http(settings) => {
        if let Some(settings) = settings {
          sessions.learn(settings);
        }
        Some(seen)
      }
    }
  }

  /// `None`: we said before that we don't take it.
  fn request(
    &self,
    mut send: quinn::SendStream,
    mut seen: Seen,
  ) -> Option<Result<Both, ConnectionErrorIncoming>> {
    let id = u64::from(VarInt::from(send.id()));
    let mut desk = self.desk.lock();
    if desk.end.is_some_and(|end| id >= end) {
      let code = var_int(Code::H3_REQUEST_REJECTED.value());
      let _ = send.reset(code);
      let _ = seen.stream.stop(code);
      return None;
    }
    desk.last = Some(desk.last.map_or(id, |last| last.max(id)));
    let line = Arc::new(Line::new());
    desk.fresh = Some(Fresh {
      id,
      line: Arc::clone(&line),
      stopped: Box::pin(send.stopped()),
      is_early: seen.stream.is_0rtt(),
    });
    drop(desk);
    let send = Sender::new(send, Some(Arc::clone(&line)), None);
    let receive = Receiver::new(seen, Some(line), UNREAD);
    Some(send.and_then(|send| receive.map(|receive| Both { send, receive })))
  }
}

impl quic::Connection<Bytes> for Transport {
  type RecvStream = Receiver;
  type OpenStreams = Opener;

  fn poll_accept_recv(
    &mut self,
    context: &mut Context<'_>,
  ) -> Poll<Result<Receiver, ConnectionErrorIncoming>> {
    loop {
      if let Some((index, seen)) = first_ready(&mut self.looking_one_way, context) {
        drop(self.looking_one_way.remove(index));
        if let Some(seen) = self.sort(seen, None) {
          return Poll::Ready(Receiver::new(seen, None, UNREAD));
        }
        continue;
      }
      let next = self.incoming.get_or_insert_with(|| {
        let connection = self.connection.clone();
        Box::pin(async move { connection.accept_uni().await })
      });
      let stream = ready!(next.as_mut().poll(context));
      self.incoming = None;
      let stream = stream.map_err(convert)?;
      if self.sessions.is_none() {
        // These streams live as long as the connection, and what they say is small.
        return Poll::Ready(Receiver::new(Seen::unread(stream), None, UNREAD));
      }
      self.looking_one_way.push(Box::pin(look(stream, false)));
    }
  }

  fn poll_accept_bidi(
    &mut self,
    context: &mut Context<'_>,
  ) -> Poll<Result<Both, ConnectionErrorIncoming>> {
    loop {
      if let Some((index, seen)) = first_ready(&mut self.looking_both_ways, context) {
        drop(self.looking_both_ways.remove(index));
        let send = self.waiting.remove(index);
        let mut send = Some(send);
        if let Some(seen) = self.sort(seen, Some(&mut send))
          && let Some(send) = send
          && let Some(both) = self.request(send, seen)
        {
          return Poll::Ready(both);
        }
        continue;
      }
      let next = self.requests.get_or_insert_with(|| {
        let connection = self.connection.clone();
        Box::pin(async move { connection.accept_bi().await })
      });
      let accepted = ready!(next.as_mut().poll(context));
      self.requests = None;
      let (send, receive) = accepted.map_err(convert)?;
      if self.sessions.is_none() {
        if let Some(both) = self.request(send, Seen::unread(receive)) {
          return Poll::Ready(both);
        }
        continue;
      }
      self.waiting.push(send);
      self.looking_both_ways.push(Box::pin(look(receive, true)));
    }
  }

  fn opener(&self) -> Opener {
    self.opener.clone()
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
  /// Settings that the library doesn't send.
  settings: &'static [(u64, u64)],
  both: Option<Task<Result<Pair, ConnectionError>>>,
  one: Option<Task<Result<quinn::SendStream, ConnectionError>>>,
}

impl Opener {
  fn new(connection: quinn::Connection, settings: &'static [(u64, u64)]) -> Self {
    Self {
      connection,
      settings,
      both: None,
      one: None,
    }
  }
}

impl Clone for Opener {
  fn clone(&self) -> Self {
    Self::new(self.connection.clone(), self.settings)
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
        send: Sender::new(send, None, Some(CANCELLED))?,
        receive: Receiver::new(Seen::unread(receive), None, CANCELLED)?,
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
    let sender = opened.map_err(convert).and_then(|send| {
      let mut sender = Sender::new(send, None, None)?;
      sender.settings = self.settings;
      Ok(sender)
    });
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
  /// What was read before the library got it.
  first: Bytes,
  stream: quinn::RecvStream,
  id: StreamId,
  line: Option<Arc<Line>>,
  /// What the other end hears when nobody reads to the end.
  code_on_drop: Code,
  is_over: bool,
}

impl Receiver {
  fn new(
    seen: Seen,
    line: Option<Arc<Line>>,
    code_on_drop: Code,
  ) -> Result<Self, ConnectionErrorIncoming> {
    let (first, stream) = (seen.first, seen.stream);
    let id = stream_id(stream.id())?;
    Ok(Self {
      first,
      stream,
      id,
      line,
      code_on_drop,
      is_over: false,
    })
  }
}

/// What is there of a stream. A packet carries little more than 1 KB, and everything after this
/// has work with each piece, so those that came together become one.
pub async fn read_piece(stream: &mut quinn::RecvStream) -> Result<Option<Bytes>, ReadError> {
  let mut pieces = [const { Bytes::new() }; PACKETS_IN_PIECE];
  let Some(count) = stream.read_chunks(&mut pieces).await? else {
    return Ok(None);
  };
  let pieces = pieces.get_mut(..count).unwrap_or_default();
  if let [piece] = pieces {
    return Ok(Some(std::mem::take(piece)));
  }
  Ok(Some(pieces.concat().into()))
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
    if !self.first.is_empty() {
      return Poll::Ready(Ok(Some(std::mem::take(&mut self.first))));
    }
    // It keeps nothing between two calls, so a new one each time loses nothing.
    let piece = ready!(pin!(read_piece(&mut self.stream)).poll(context));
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
      let length = u64::try_from(piece.len()).unwrap_or(u64::MAX);
      let left = line.budget.load(Ordering::Relaxed).saturating_sub(length);
      line.budget.store(left, Ordering::Relaxed);
    }
    Poll::Ready(Ok(Some(piece)))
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
      let _ = self.stream.stop(var_int(self.code_on_drop.value()));
    }
  }
}

/// Something to send.
enum Piece {
  Library(WriteBuf<Bytes>),
  Own(Bytes),
}

impl Piece {
  fn chunk(&self) -> &[u8] {
    match self {
      Self::Library(piece) => piece.chunk(),
      Self::Own(piece) => piece,
    }
  }

  fn advance(&mut self, count: usize) {
    match self {
      Self::Library(piece) => piece.advance(count),
      Self::Own(piece) => piece.advance(count),
    }
  }
}

pub struct Sender {
  stream: quinn::SendStream,
  id: StreamId,
  writing: Option<Piece>,
  /// The first piece may have to say more than the library knows.
  settings: &'static [(u64, u64)],
  line: Option<Arc<Line>>,
  /// Without a line: what the other end hears when nobody finishes it.
  code_on_drop: Option<Code>,
  is_over: bool,
}

impl Sender {
  fn new(
    stream: quinn::SendStream,
    line: Option<Arc<Line>>,
    code_on_drop: Option<Code>,
  ) -> Result<Self, ConnectionErrorIncoming> {
    let id = stream_id(stream.id())?;
    Ok(Self {
      stream,
      id,
      writing: None,
      settings: &[],
      line,
      code_on_drop,
      is_over: false,
    })
  }
}

impl quic::SendStream<Bytes> for Sender {
  fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
    while let Some(data) = self
      .writing
      .as_mut()
      .filter(|data| !data.chunk().is_empty())
    {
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
    let mut data = data.into();
    let settings = std::mem::take(&mut self.settings);
    self.writing = Some(if settings.is_empty() {
      Piece::Library(data)
    } else {
      let written = data.copy_to_bytes(data.remaining());
      Piece::Own(add_settings(&written, settings).unwrap_or(written))
    });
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
    let code = match &self.line {
      Some(line) => line.code_on_drop.load(Ordering::Relaxed),
      None => self.code_on_drop.map_or(0, |code| code.value()),
    };
    if code != 0 && !self.is_over {
      let _ = self.stream.reset(var_int(code));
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
