//! Carries a session between a client and a server.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use http_body_util::BodyExt;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout};

use crate::body::{Body, BoxError};
use crate::session::{Broken, Came, Reader, Session, SessionWay, Writer};
use crate::varint;

/// Messages about a session.
const CLOSE: u64 = 0x2843;
const DRAIN: u64 = 0x78ae;
/// They limit streams and bytes between two neighbours, so they end here. We don't use them.
const FLOW_CONTROL: std::ops::RangeInclusive<u64> = 0x190b_4d3d..=0x190b_4d44;
/// The largest message, in bytes. A goodbye has at most 1 KB of text.
const LARGEST_MESSAGE: usize = 16 * 1024;
/// For both ends to hear the last words.
const GOODBYE: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug)]
pub struct SessionLimits {
  /// Open streams that each side started.
  pub streams: usize,
  /// Of each side. More are dropped.
  pub datagrams_per_second: Option<u32>,
  /// While nothing moves.
  pub idle: Duration,
  pub lifetime: Option<Duration>,
  /// How long a session may go on after both ends heard that it has to end.
  pub leave: Duration,
}

/// What went through.
#[derive(Debug, Default)]
pub struct SessionNumbers {
  pub streams: AtomicU64,
  pub refused_streams: AtomicU64,
  pub datagrams: AtomicU64,
  /// They didn't fit through the network behind us, or were too many.
  pub lost_datagrams: AtomicU64,
  pub bytes_from_client: AtomicU64,
  pub bytes_to_client: AtomicU64,
}

/// Why a session is over.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionEnd {
  Client,
  Server,
  /// The connection of one of them broke.
  ClientLost,
  ServerLost,
  Idle,
  Lifetime,
  /// The gateway had to end it.
  Left,
}

impl SessionEnd {
  #[must_use]
  pub fn is_clean(self) -> bool {
    !matches!(self, Self::ClientLost | Self::ServerLost)
  }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Side {
  Client,
  Server,
}

/// The numbers of this session and of all.
#[derive(Clone)]
pub struct Meter(pub [std::sync::Arc<SessionNumbers>; 2]);

impl Meter {
  fn add(&self, which: impl Fn(&SessionNumbers) -> &AtomicU64, count: usize) {
    for numbers in &self.0 {
      which(numbers).fetch_add(count as u64, Ordering::Relaxed);
    }
  }

  fn bytes(&self, from: Side, count: usize) {
    match from {
      Side::Client => self.add(|all| &all.bytes_from_client, count),
      Side::Server => self.add(|all| &all.bytes_to_client, count),
    }
  }

  /// Changes with everything that moves.
  fn sum(&self) -> u64 {
    let [mine, _] = &self.0;
    let all = [
      &mine.streams,
      &mine.datagrams,
      &mine.bytes_from_client,
      &mine.bytes_to_client,
    ];
    all.iter().map(|one| one.load(Ordering::Relaxed)).sum()
  }
}

/// One side of a session, seen from here.
struct End {
  session: Session,
  way: SessionWay,
  messages: Messages,
  streams: JoinSet<()>,
  /// The current second, and the datagrams in it.
  second: (Instant, u32),
}

impl End {
  fn new(session: Session) -> Self {
    Self {
      way: session.way(),
      session,
      messages: Messages::default(),
      streams: JoinSet::new(),
      second: (Instant::now(), 0),
    }
  }

  /// Whether one more datagram of this side is within the limit.
  fn may_send(&mut self, most: Option<u32>) -> bool {
    if self.second.0.elapsed() >= Duration::from_secs(1) {
      self.second = (Instant::now(), 0);
    }
    let is_within = most.is_none_or(|most| self.second.1 < most);
    self.second.1 = self.second.1.saturating_add(1);
    is_within
  }

  fn say(&self, message: Bytes) -> impl Future<Output = ()> + Send + use<> {
    self.send(Ok(message))
  }

  /// The other end sees that something went wrong.
  fn break_off(&self) -> impl Future<Output = ()> + Send + use<> {
    self.send(Err("the other side is gone".into()))
  }

  fn send(&self, message: Result<Bytes, BoxError>) -> impl Future<Output = ()> + Send + use<> {
    let outgoing = self.session.outgoing.clone();
    async move {
      if let Some(outgoing) = outgoing {
        let _ = timeout(GOODBYE, outgoing.send(message)).await;
      }
    }
  }
}

enum Event {
  Stream(Side, Came),
  Datagram(Side, Bytes),
  Message(Side, u64, Bytes),
  End(SessionEnd),
  Leave,
  Done,
  Look,
}

/// Passes everything on until one side ends the session or it has to end.
pub async fn carry(
  client: Session,
  server: Session,
  limits: SessionLimits,
  leave: impl Future<Output = ()>,
  meter: Meter,
) -> SessionEnd {
  let (mut client, mut server) = (End::new(client), End::new(server));
  let mut leave = std::pin::pin!(leave);
  let end = limits.lifetime.map(|lifetime| Instant::now() + lifetime);
  let mut has_to_leave: Option<Instant> = None;
  let mut last = (Instant::now(), meter.sum());
  let reason = loop {
    let look = [Some(last.0 + limits.idle), end, has_to_leave];
    let look = look.into_iter().flatten().min().unwrap_or(last.0);
    let event = tokio::select! {
      Some(came) = client.session.streams.recv() => Event::Stream(Side::Client, came),
      Some(came) = server.session.streams.recv() => Event::Stream(Side::Server, came),
      Some(content) = client.session.datagrams.recv() => Event::Datagram(Side::Client, content),
      Some(content) = server.session.datagrams.recv() => Event::Datagram(Side::Server, content),
      next = client.messages.next(&mut client.session.incoming) => match next {
        Next::Message(kind, whole) => Event::Message(Side::Client, kind, whole),
        Next::End => Event::End(SessionEnd::Client),
        Next::Broken => Event::End(SessionEnd::ClientLost),
      },
      next = server.messages.next(&mut server.session.incoming) => match next {
        Next::Message(kind, whole) => Event::Message(Side::Server, kind, whole),
        Next::End => Event::End(SessionEnd::Server),
        Next::Broken => Event::End(SessionEnd::ServerLost),
      },
      Some(_) = client.streams.join_next() => Event::Done,
      Some(_) = server.streams.join_next() => Event::Done,
      () = leave.as_mut(), if has_to_leave.is_none() => Event::Leave,
      () = sleep_until(look) => Event::Look,
    };
    match event {
      Event::Stream(side, came) => {
        let (from, to) = match side {
          Side::Client => (&mut client, &server.way),
          Side::Server => (&mut server, &client.way),
        };
        if from.streams.len() >= limits.streams {
          meter.add(|all| &all.refused_streams, 1);
          came.reject();
        } else {
          meter.add(|all| &all.streams, 1);
          from
            .streams
            .spawn(pass_both(came, to.clone(), side, meter.clone()));
        }
      }
      Event::Datagram(side, content) => {
        let (from, to) = match side {
          Side::Client => (&mut client, &server.way),
          Side::Server => (&mut server, &client.way),
        };
        if from.may_send(limits.datagrams_per_second) && to.send_datagram(&content) {
          meter.add(|all| &all.datagrams, 1);
          meter.bytes(side, content.len());
        } else {
          meter.add(|all| &all.lost_datagrams, 1);
        }
      }
      Event::Message(side, kind, whole) => {
        if !FLOW_CONTROL.contains(&kind) {
          let to = if side == Side::Client {
            &server
          } else {
            &client
          };
          to.say(whole).await;
        }
        if kind == CLOSE {
          break match side {
            Side::Client => SessionEnd::Client,
            Side::Server => SessionEnd::Server,
          };
        }
      }
      Event::End(reason) => break reason,
      Event::Leave => {
        has_to_leave = Some(Instant::now() + limits.leave);
        let drain = message(DRAIN, &[]);
        tokio::join!(client.say(drain.clone()), server.say(drain));
      }
      Event::Done => {}
      Event::Look => {
        let now = Instant::now();
        let ended = if has_to_leave.is_some_and(|end| now >= end) {
          Some((SessionEnd::Left, "the gateway is going away"))
        } else if end.is_some_and(|end| now >= end) {
          Some((SessionEnd::Lifetime, "the session has lasted long enough"))
        } else if meter.sum() == last.1 {
          Some((SessionEnd::Idle, "nothing happened for too long"))
        } else {
          None
        };
        if let Some((reason, text)) = ended {
          let mut close = vec![0; 4];
          close.extend_from_slice(text.as_bytes());
          let close = message(CLOSE, &close);
          tokio::join!(client.say(close.clone()), server.say(close));
          break reason;
        }
        last = (now, meter.sum());
      }
    }
  };
  match reason {
    SessionEnd::ClientLost => server.break_off().await,
    SessionEnd::ServerLost => client.break_off().await,
    _ => {}
  }
  // Streams that are still open end with the session.
  client.streams.shutdown().await;
  server.streams.shutdown().await;
  client.session.outgoing = None;
  server.session.outgoing = None;
  let rest = async {
    tokio::join!(
      read_rest(&mut client.session.incoming),
      read_rest(&mut server.session.incoming)
    )
  };
  let _ = timeout(GOODBYE, rest).await;
  reason
}

async fn read_rest(body: &mut Body) {
  while let Some(Ok(_)) = body.frame().await {}
}

/// One stream, with its other direction if it has one.
async fn pass_both(came: Came, to: SessionWay, side: Side, meter: Meter) {
  let opened = to.open(came.writer.is_some()).await;
  let Ok((writer, reader)) = opened else {
    return;
  };
  let there = pass(came.reader, writer, side, &meter);
  let back = async {
    if let Some((reader, writer)) = reader.zip(came.writer) {
      let other = match side {
        Side::Client => Side::Server,
        Side::Server => Side::Client,
      };
      pass(reader, writer, other, &meter).await;
    }
  };
  tokio::join!(there, back);
}

async fn pass(mut from: Reader, mut to: Writer, side: Side, meter: &Meter) {
  let mut stopped = std::pin::pin!(to.stopped());
  loop {
    let piece = tokio::select! {
      piece = from.read() => piece,
      broken = stopped.as_mut() => {
        if let Broken::Code(code) = broken {
          from.stop(code);
          to.forget();
        }
        return;
      }
    };
    match piece {
      Ok(Some(piece)) => {
        let length = piece.len();
        match to.write(piece).await {
          Ok(()) => meter.bytes(side, length),
          Err(Broken::Code(code)) => {
            from.stop(code);
            to.forget();
            return;
          }
          Err(Broken::Lost) => return,
        }
      }
      Ok(None) => return to.finish(),
      Err(Broken::Code(code)) => return to.reset(code),
      Err(Broken::Lost) => return,
    }
  }
}

fn message(kind: u64, content: &[u8]) -> Bytes {
  let mut message = BytesMut::new();
  varint::put(&mut message, kind);
  varint::put(&mut message, content.len() as u64);
  message.extend_from_slice(content);
  message.freeze()
}

/// Finds the borders of messages (RFC 9297, section 3.2), so that ours never end up inside one.
#[derive(Default)]
struct Messages {
  bytes: BytesMut,
}

enum Next {
  Message(u64, Bytes),
  End,
  Broken,
}

impl Messages {
  async fn next(&mut self, body: &mut Body) -> Next {
    loop {
      if let Some((kind, whole)) = self.take() {
        return Next::Message(kind, whole);
      }
      if self.bytes.len() > LARGEST_MESSAGE {
        return Next::Broken;
      }
      match body.frame().await {
        Some(Ok(frame)) => {
          if let Ok(data) = frame.into_data() {
            self.bytes.extend_from_slice(&data);
          }
        }
        Some(Err(_)) => return Next::Broken,
        None if self.bytes.has_remaining() => return Next::Broken,
        None => return Next::End,
      }
    }
  }

  /// One whole message with its head.
  fn take(&mut self) -> Option<(u64, Bytes)> {
    let mut rest = self.bytes.as_ref();
    let kind = varint::take(&mut rest)?;
    let length = usize::try_from(varint::take(&mut rest)?).ok()?;
    rest.get(..length)?;
    let head = self.bytes.len() - rest.len();
    Some((kind, self.bytes.split_to(head + length).freeze()))
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn finds_the_borders_of_messages() {
    let (close, drain) = (message(CLOSE, &[0, 0, 0, 7, b'x']), message(DRAIN, &[]));
    let both = [&close[..], &drain[..]].concat();
    for cut in 0..both.len() {
      let mut messages = Messages::default();
      let mut found = Vec::new();
      for part in [&both[..cut], &both[cut..]] {
        messages.bytes.extend_from_slice(part);
        found.extend(std::iter::from_fn(|| messages.take()));
      }
      let expected = [(CLOSE, close.clone()), (DRAIN, drain.clone())];
      assert_eq!(found, expected, "cut at {cut}");
    }
  }

  #[tokio::test]
  async fn an_endless_message_is_an_error() {
    let endless = message(CLOSE, &[0; LARGEST_MESSAGE + 10]);
    let part = endless.slice(..LARGEST_MESSAGE + 5);
    let body = http_body_util::Full::new(part);
    let mut body = body.map_err(|never| match never {}).boxed_unsync();
    let next = Messages::default().next(&mut body).await;
    assert!(matches!(next, Next::Broken));
  }
}
