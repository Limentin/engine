//! `WebTransport` sessions (draft-ietf-webtrans-http3). A session starts with a request, and its
//! streams and datagrams name the stream of that request. The HTTP/3 library never sees them.

use std::any::Any;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bytes::{Bytes, BytesMut};
use http_body::Frame;
use http_body_util::{BodyExt, StreamBody};
use quinn::{ConnectionError, ReadError, RecvStream, SendStream, TransportConfig, VarInt};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

use crate::body::{Body, BoxError};
use crate::peek::{Start, look};
use crate::transport::{read_piece, var_int};
use crate::varint;

/// What the first number of a stream says if it belongs to a session.
pub const BOTH_WAYS: u64 = 0x41;
pub const ONE_WAY: u64 = 0x54;
/// Sessions at the same time on one connection.
pub const MOST_SESSIONS: usize = 16;
/// The same for UDP tunnels, which are much smaller. A browser opens one for each server.
pub const MOST_TUNNELS: usize = 256;
/// Streams and datagrams that came before their session, because packets overtake each other.
const MOST_EARLY: usize = 16;
/// Streams and datagrams of one session that nobody has taken yet.
const MOST_WAITING: usize = 64;
/// Parts of the messages about a session.
const MOST_MESSAGES: usize = 4;

/// The stream belongs to no session that we know, or there are too many.
pub const REJECTED: u64 = 0x3994_bd84;
/// The session of the stream is over.
const SESSION_GONE: u64 = 0x170d_7b68;

/// Streams that the other end may have open at the same time in each direction, beside those of
/// HTTP/3 itself.
const MOST_STREAMS: u32 = 128 + 8;
/// Datagrams that wait for us or for the network, in bytes.
const DATAGRAMS: usize = 256 * 1024;

/// Lets the other end send datagrams.
pub fn allow_datagrams(transport: &mut TransportConfig) {
  transport
    .datagram_receive_buffer_size(Some(DATAGRAMS))
    .datagram_send_buffer_size(DATAGRAMS);
}

/// Lets the other end open streams and send datagrams.
pub fn allow_sessions(transport: &mut TransportConfig) {
  allow_datagrams(transport);
  transport
    .max_concurrent_bidi_streams(MOST_STREAMS.into())
    .max_concurrent_uni_streams(MOST_STREAMS.into());
}

/// The sessions of one connection.
#[derive(Clone)]
pub struct Sessions(Arc<Shared>);

struct Shared {
  quic: quinn::Connection,
  inner: Mutex<Inner>,
  settings: watch::Sender<Option<Settings>>,
  most: usize,
}

#[derive(Default)]
struct Inner {
  open: HashMap<u64, Inbox>,
  early_streams: Vec<(u64, Came)>,
  early_datagrams: Vec<(u64, Bytes)>,
}

struct Inbox {
  streams: mpsc::Sender<Came>,
  datagrams: mpsc::Sender<Bytes>,
}

/// What the other end says about itself at the start of a connection.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Settings {
  pub webtransport: bool,
  pub extended_connect: bool,
  pub datagrams: bool,
}

/// A stream of the other end.
pub struct Came {
  pub reader: Reader,
  /// If it goes both ways.
  pub writer: Option<Writer>,
}

/// Tells the other end why it stops when nobody has read to the end.
pub struct Reader {
  first: Bytes,
  stream: RecvStream,
  is_over: bool,
}

/// The same for writing.
pub struct Writer {
  stream: SendStream,
  is_over: bool,
}

/// How a stream ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Broken {
  /// The other end gave this reason. Applications choose them, so they are passed on.
  Code(u64),
  Lost,
}

impl Sessions {
  /// `most` of them at the same time.
  pub fn new(quic: quinn::Connection, most: usize) -> Self {
    Self(Arc::new(Shared {
      quic,
      inner: Mutex::default(),
      settings: watch::Sender::new(None),
      most,
    }))
  }

  fn lock(&self) -> MutexGuard<'_, Inner> {
    self.0.inner.lock().unwrap_or_else(PoisonError::into_inner)
  }

  pub fn learn(&self, settings: Settings) {
    self.0.settings.send_replace(Some(settings));
  }

  /// What the other end said, as soon as it is there.
  pub async fn settings(&self) -> Settings {
    let mut settings = self.0.settings.subscribe();
    let known = settings.wait_for(Option::is_some).await;
    known.ok().and_then(|known| *known).unwrap_or_default()
  }

  /// `None`: this connection has too many.
  pub fn open(
    &self,
    id: u64,
    incoming: Body,
    keep: Box<dyn Any + Send>,
  ) -> Option<(Session, Body)> {
    let (streams, new_streams) = mpsc::channel(MOST_WAITING);
    let (datagrams, new_datagrams) = mpsc::channel(MOST_WAITING);
    let mut inner = self.lock();
    if inner.open.len() >= self.0.most {
      return None;
    }
    for (_, came) in inner.early_streams.extract_if(.., |(of, _)| *of == id) {
      let _ = streams.try_send(came);
    }
    for (_, datagram) in inner.early_datagrams.extract_if(.., |(of, _)| *of == id) {
      let _ = datagrams.try_send(datagram);
    }
    inner.open.insert(id, Inbox { streams, datagrams });
    drop(inner);
    let (outgoing, messages) = mpsc::channel(MOST_MESSAGES);
    let session = Session {
      sessions: self.clone(),
      id,
      streams: new_streams,
      datagrams: new_datagrams,
      incoming,
      outgoing: Some(outgoing),
      _keep: keep,
    };
    Some((session, StreamBody::new(Channel(messages)).boxed_unsync()))
  }

  pub fn stream_came(&self, id: u64, came: Came) {
    let mut inner = self.lock();
    let rejected = match inner.open.get(&id) {
      Some(inbox) => inbox.streams.try_send(came).err().map(|error| match error {
        mpsc::error::TrySendError::Full(came) | mpsc::error::TrySendError::Closed(came) => came,
      }),
      None if inner.early_streams.len() < MOST_EARLY => {
        inner.early_streams.push((id, came));
        None
      }
      None => Some(came),
    };
    drop(inner);
    if let Some(came) = rejected {
      came.reject();
    }
  }

  /// Datagrams may get lost anyway, so nobody waits for a place.
  pub fn datagram_came(&self, mut datagram: Bytes) {
    let mut rest = datagram.as_ref();
    let Some(quarter) = varint::take(&mut rest) else {
      return;
    };
    let id = quarter.saturating_mul(4);
    let start = datagram.len() - rest.len();
    let content = datagram.split_off(start);
    let mut inner = self.lock();
    match inner.open.get(&id) {
      Some(inbox) => {
        let _ = inbox.datagrams.try_send(content);
      }
      None if inner.early_datagrams.len() < MOST_EARLY => {
        inner.early_datagrams.push((id, content));
      }
      None => {}
    }
  }

  /// Hands out streams that a server opens both ways, until the connection ends.
  pub async fn take_streams(self) {
    let mut looking = JoinSet::new();
    loop {
      let accepted = tokio::select! {
        accepted = self.0.quic.accept_bi() => accepted,
        Some(_) = looking.join_next(), if !looking.is_empty() => continue,
      };
      let Ok((send, receive)) = accepted else {
        return;
      };
      let sessions = self.clone();
      looking.spawn(async move {
        let seen = look(receive, true).await;
        let came = Came {
          reader: Reader::new(seen.first, seen.stream),
          writer: Some(Writer::new(send)),
        };
        match seen.start {
          Start::Session(id) => sessions.stream_came(id, came),
          Start::Http(_) => came.reject(),
        }
      });
    }
  }

  /// Hands out datagrams until the connection ends.
  pub async fn take_datagrams(self) {
    while let Ok(datagram) = self.0.quic.read_datagram().await {
      self.datagram_came(datagram);
    }
  }
}

/// A channel as a body.
struct Channel(mpsc::Receiver<Result<Bytes, BoxError>>);

impl futures_core::Stream for Channel {
  type Item = Result<Frame<Bytes>, BoxError>;

  fn poll_next(
    mut self: std::pin::Pin<&mut Self>,
    context: &mut std::task::Context<'_>,
  ) -> std::task::Poll<Option<Self::Item>> {
    let next = self.0.poll_recv(context);
    next.map(|bytes| bytes.map(|bytes| bytes.map(Frame::data)))
  }
}

/// In the extensions of a request that starts a session. Whoever takes it answers with status 200
/// and the body that comes with it.
#[derive(Clone)]
pub struct Offer(Arc<Mutex<Option<(Session, Body)>>>);

impl Offer {
  pub(crate) fn new(session: Session, messages: Body) -> Self {
    Self(Arc::new(Mutex::new(Some((session, messages)))))
  }

  #[must_use]
  pub fn take(&self) -> Option<(Session, Body)> {
    self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
  }
}

/// In the extensions of a request that asks for a UDP tunnel (RFC 9298). The bodies of the request
/// and the answer are a second way, for clients that don't send datagrams.
#[derive(Clone)]
pub struct WantsUdp(Arc<Mutex<Option<TunnelDatagrams>>>);

impl WantsUdp {
  pub(crate) fn new(session: Session) -> Self {
    let datagrams = TunnelDatagrams {
      way: session.way(),
      session,
    };
    Self(Arc::new(Mutex::new(Some(datagrams))))
  }

  #[must_use]
  pub fn take(&self) -> Option<TunnelDatagrams> {
    self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
  }
}

/// The datagrams of one tunnel. Dropping it ends them.
pub struct TunnelDatagrams {
  session: Session,
  way: SessionWay,
}

impl TunnelDatagrams {
  /// `None` once there are no more.
  pub async fn receive(&mut self) -> Option<Bytes> {
    self.session.datagrams.recv().await
  }

  /// Whether the client understands datagrams. Both QUIC and HTTP/3 have a setting for it (RFC
  /// 9297), and only the first one is there from the start.
  #[must_use]
  pub fn are_possible(&self) -> bool {
    let settings = *self.session.sessions.0.settings.borrow();
    self.way.quic.max_datagram_size().is_some()
      && settings.is_none_or(|settings| settings.datagrams)
  }

  /// `false`: it doesn't fit through, and is lost like in a network with smaller packets.
  #[must_use]
  pub fn send(&self, content: &[u8]) -> bool {
    self.way.send_datagram(content)
  }
}

/// One end of a session. Dropping it ends everything that belongs to it.
pub struct Session {
  sessions: Sessions,
  id: u64,
  pub(crate) streams: mpsc::Receiver<Came>,
  pub(crate) datagrams: mpsc::Receiver<Bytes>,
  /// Messages about the session itself. Its end is the end of the session.
  pub(crate) incoming: Body,
  pub(crate) outgoing: Option<mpsc::Sender<Result<Bytes, BoxError>>>,
  _keep: Box<dyn Any + Send>,
}

impl Drop for Session {
  fn drop(&mut self) {
    self.sessions.lock().open.remove(&self.id);
  }
}

impl Session {
  /// What opens streams and sends datagrams.
  pub(crate) fn way(&self) -> SessionWay {
    SessionWay {
      quic: self.sessions.0.quic.clone(),
      id: self.id,
    }
  }
}

#[derive(Clone)]
pub struct SessionWay {
  quic: quinn::Connection,
  id: u64,
}

impl SessionWay {
  /// Waits until the other end lets us open one more.
  pub async fn open(&self, both_ways: bool) -> Result<(Writer, Option<Reader>), ConnectionError> {
    let (stream, reader) = if both_ways {
      let (send, receive) = self.quic.open_bi().await?;
      (send, Some(Reader::new(Bytes::new(), receive)))
    } else {
      (self.quic.open_uni().await?, None)
    };
    let mut writer = Writer::new(stream);
    let mut head = BytesMut::new();
    varint::put(&mut head, if both_ways { BOTH_WAYS } else { ONE_WAY });
    varint::put(&mut head, self.id);
    let _ = writer.write(head.freeze()).await;
    Ok((writer, reader))
  }

  /// `false`: it doesn't fit through, or the connection is gone.
  pub fn send_datagram(&self, content: &[u8]) -> bool {
    let mut datagram = BytesMut::with_capacity(content.len() + 8);
    varint::put(&mut datagram, self.id / 4);
    datagram.extend_from_slice(content);
    self.quic.send_datagram(datagram.freeze()).is_ok()
  }
}

impl Came {
  pub fn reject(self) {
    self.reader.stop(REJECTED);
    if let Some(writer) = self.writer {
      writer.reset(REJECTED);
    }
  }
}

impl Reader {
  /// `first` was read already.
  pub fn new(first: Bytes, stream: RecvStream) -> Self {
    Self {
      first,
      stream,
      is_over: false,
    }
  }

  /// `None` at the end.
  pub async fn read(&mut self) -> Result<Option<Bytes>, Broken> {
    if !self.first.is_empty() {
      return Ok(Some(std::mem::take(&mut self.first)));
    }
    match read_piece(&mut self.stream).await {
      Ok(Some(piece)) => Ok(Some(piece)),
      Ok(None) => {
        self.is_over = true;
        Ok(None)
      }
      Err(error) => {
        self.is_over = true;
        Err(match error {
          ReadError::Reset(code) => Broken::Code(code.into_inner()),
          _ => Broken::Lost,
        })
      }
    }
  }

  pub fn stop(mut self, code: u64) {
    self.is_over = true;
    let _ = self.stream.stop(var_int(code));
  }
}

impl Drop for Reader {
  fn drop(&mut self) {
    if !self.is_over {
      let _ = self.stream.stop(var_int(SESSION_GONE));
    }
  }
}

impl Writer {
  pub fn new(stream: SendStream) -> Self {
    Self {
      stream,
      is_over: false,
    }
  }

  pub async fn write(&mut self, piece: Bytes) -> Result<(), Broken> {
    self
      .stream
      .write_chunk(piece)
      .await
      .map_err(|error| match error {
        quinn::WriteError::Stopped(code) => Broken::Code(code.into_inner()),
        _ => Broken::Lost,
      })
  }

  /// Ready once the other end wants no more.
  pub fn stopped(&self) -> impl Future<Output = Broken> + Send + 'static {
    let stopped = self.stream.stopped();
    async move {
      match stopped.await {
        Ok(Some(code)) => Broken::Code(VarInt::into_inner(code)),
        _ => Broken::Lost,
      }
    }
  }

  pub fn finish(mut self) {
    self.is_over = true;
    let _ = self.stream.finish();
  }

  pub fn reset(mut self, code: u64) {
    self.is_over = true;
    let _ = self.stream.reset(var_int(code));
  }
}

impl Writer {
  /// The other end stopped it, which ends it by itself.
  pub fn forget(&mut self) {
    self.is_over = true;
  }
}

impl Drop for Writer {
  fn drop(&mut self) {
    if !self.is_over {
      let _ = self.stream.reset(var_int(SESSION_GONE));
    }
  }
}
