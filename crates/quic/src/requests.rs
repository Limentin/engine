//! The requests of a connection that only has requests (RFC 9114): no `WebTransport`, no tunnels for
//! UDP, and nothing that came before the end of the handshake. It is what nearly every client does,
//! and so it goes without a library. One task goes on with every request that can go on, and QUIC
//! puts what they all have to say into the same packets.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use futures_util::stream::{FuturesUnordered, Stream as _};
use h3::error::Code;
use http::Method;
use limentin_message::{Fields, Head, ToClient};
use quinn::{ConnectionError, RecvStream, SendStream};
use tokio::time::{Instant, Sleep, sleep_until, timeout, timeout_at};

use crate::connection::Connection;
use crate::reading::{Broken, Incoming, Pieces, Source};
use crate::serve::{Limits, urgency};
use crate::stream::Stream;
use crate::transport::var_int;
use crate::varint;

/// The largest head of a request, in bytes.
pub const LARGEST_HEAD: usize = 64 * 1024;
/// The largest settings of a client.
const LARGEST_SETTINGS: usize = 4096;
/// Answers whose last bytes may not have reached their client yet.
const MOST_RECENT: usize = 128;
/// Requests that a client may give up, more than those that it waits for.
const MOST_GIVEN_UP: usize = 200;
/// The first number of a request that no client reaches.
const NO_END: u64 = (1 << 62) - 4;

const CONTROL: u64 = 0;
const PUSH: u64 = 1;
const ENCODER: u64 = 2;
const DECODER: u64 = 3;

pub const DATA: u64 = 0;
pub const HEADERS: u64 = 1;
const CANCEL_PUSH: u64 = 3;
const SETTINGS: u64 = 4;
const GOODBYE: u64 = 7;
const MAX_PUSH: u64 = 13;

/// What all requests of a connection share.
pub struct Shared {
  pub quic: quinn::Connection,
  /// Closing the connection takes back what a client doesn't have yet, so somebody has to remember
  /// these.
  recent: Mutex<VecDeque<SendStream>>,
  /// Answers that broke off.
  broken: Queue<SendStream>,
  /// Requests that their client gave up, less those that went well.
  given_up: AtomicUsize,
}

impl Shared {
  /// A client that only starts work and stops it has to go (CVE-2023-44487).
  pub fn gave_up(&self) {
    if self.given_up.fetch_add(1, Ordering::Relaxed) >= MOST_GIVEN_UP {
      self.close(Code::H3_EXCESSIVE_LOAD);
    }
  }

  fn went_well(&self) {
    let less = |count: usize| count.checked_sub(1);
    let _ = self
      .given_up
      .try_update(Ordering::Relaxed, Ordering::Relaxed, less);
  }

  fn recent(&self) -> MutexGuard<'_, VecDeque<SendStream>> {
    self.recent.lock().unwrap_or_else(PoisonError::into_inner)
  }

  /// An answer is complete.
  pub fn keep(&self, stream: SendStream) {
    self.went_well();
    let mut recent = self.recent();
    if recent.len() >= MOST_RECENT {
      recent.pop_front();
    }
    recent.push_back(stream);
  }

  /// An answer breaks off. What the client can have of it still goes out first, because it may ask for
  /// the rest later.
  pub fn break_off(&self, stream: SendStream) {
    let broken = self.broken.lock();
    broken.unwrap_or_else(PoisonError::into_inner).push(stream);
  }

  /// The client did something that nobody may do.
  pub fn close(&self, code: Code) {
    self.quic.close(var_int(code.value()), b"");
  }
}

/// Where a connection is on its way to the end.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Stage {
  Open,
  /// The client knows that it is over, but not since long enough.
  Goodbye(Instant),
  /// Nothing new gets an answer.
  Closed,
}

/// Adds a frame.
fn frame(kind: u64, content: &[u8], to: &mut BytesMut) {
  varint::put(to, kind);
  varint::put(to, content.len() as u64);
  to.extend_from_slice(content);
}

/// The beginning of our own control stream.
fn first_words() -> BytesMut {
  let mut settings = BytesMut::new();
  // The largest head, and that WebSockets can be requests (RFC 9220).
  for (name, value) in [(6, LARGEST_HEAD as u64), (8, 1)] {
    varint::put(&mut settings, name);
    varint::put(&mut settings, value);
  }
  let mut words = BytesMut::new();
  varint::put(&mut words, CONTROL);
  frame(SETTINGS, &settings, &mut words);
  words
}

/// Streams that came and that nobody has looked at yet.
type Queue<T> = Mutex<Vec<T>>;

async fn collect<T, F>(mut next: impl FnMut() -> F, queue: &Queue<T>)
where
  F: Future<Output = Result<T, ConnectionError>>,
{
  while let Ok(stream) = next().await {
    queue
      .lock()
      .unwrap_or_else(PoisonError::into_inner)
      .push(stream);
  }
}

fn take<T>(queue: &Queue<T>) -> Vec<T> {
  std::mem::take(&mut *queue.lock().unwrap_or_else(PoisonError::into_inner))
}

impl Connection {
  /// Answers the requests of a client until it goes, does nothing for a long time, or `leave` is
  /// ready. Then the open requests still finish.
  pub async fn serve_requests<H, F>(
    &self,
    limits: Limits,
    leave: impl Future<Output = ()>,
    answer: H,
  ) where
    H: Fn(Head, Stream) -> F,
    F: Future<Output = ()>,
  {
    let quic = &self.quic;
    let Ok(Ok(mut control)) = timeout(limits.head, quic.open_uni()).await else {
      return;
    };
    // What it says is for all requests.
    let _ = control.set_priority(i32::MAX);
    if control.write_all(&first_words()).await.is_err() {
      return;
    }
    let shared = Arc::new(Shared {
      quic: quic.clone(),
      recent: Mutex::default(),
      broken: Queue::default(),
      given_up: AtomicUsize::new(0),
    });
    let (both_ways, one_way) = (Queue::default(), Queue::default());
    let accept = pin!(collect(|| quic.accept_bi(), &both_ways));
    let listen = pin!(collect(|| quic.accept_uni(), &one_way));
    let start = |(send, receive): (SendStream, RecvStream)| {
      let shared = Arc::clone(&shared);
      let answer = &answer;
      async move {
        if let Some((head, stream)) = begin(send, receive, shared, limits).await {
          answer(head, stream).await;
        }
      }
    };
    let known = Known::default();
    let mut serving = Serving {
      requests: FuturesUnordered::new(),
      asides: FuturesUnordered::new(),
      last: None,
      stage: Stage::Open,
      broken: Vec::new(),
      worked: Instant::now(),
      idle: limits.idle,
      alarm: None,
    };
    let aside = |stream| hear_aside(stream, &known);
    let (mut accept, mut listen, mut leave) = (accept, listen, pin!(leave));
    let work = poll_fn(|cx| {
      for mut stream in serving.broken.drain(..) {
        let _ = stream.reset(var_int(Code::H3_INTERNAL_ERROR.value()));
      }
      if serving.stage == Stage::Open && leave.as_mut().poll(cx).is_ready() {
        serving.say_goodbye(&mut control, quic.rtt());
      }
      loop {
        if accept.as_mut().poll(cx).is_ready() || listen.as_mut().poll(cx).is_ready() {
          // The connection is gone.
          return Poll::Ready(());
        }
        for stream in take(&one_way) {
          serving.asides.push(aside(stream));
        }
        while let Poll::Ready(Some(heard)) = Pin::new(&mut serving.asides).poll_next(cx) {
          if let Err(code) = heard {
            shared.close(code);
            return Poll::Ready(());
          }
        }
        for (mut send, mut receive) in take(&both_ways) {
          if serving.stage == Stage::Closed {
            let code = var_int(Code::H3_REQUEST_REJECTED.value());
            let _ = (send.reset(code), receive.stop(code));
            continue;
          }
          serving.last = Some(u64::from(quinn::VarInt::from(send.id())));
          serving.requests.push(start((send, receive)));
        }
        let mut has_moved = false;
        while let Poll::Ready(Some(())) = Pin::new(&mut serving.requests).poll_next(cx) {
          has_moved = true;
        }
        serving.broken.append(&mut take(&shared.broken));
        if !serving.broken.is_empty() {
          // The connection has its turn before we have ours again.
          cx.waker().wake_by_ref();
          return Poll::Pending;
        }
        if serving.stage == Stage::Closed && serving.requests.is_empty() {
          return Poll::Ready(());
        }
        if has_moved {
          serving.worked = Instant::now();
          continue;
        }
        if serving.poll_alarm(cx).is_pending() {
          return Poll::Pending;
        }
        serving.look(&mut control, quic.rtt());
      }
    });
    work.await;
    if quic.close_reason().is_none() {
      let all_there = async {
        while let Some(stream) = { shared.recent().pop_front() } {
          let _ = stream.stopped().await;
        }
      };
      let _ = timeout(limits.idle, all_there).await;
      shared.close(Code::H3_NO_ERROR);
    }
  }
}

struct Serving<F, A> {
  requests: FuturesUnordered<F>,
  /// Streams that aren't requests.
  asides: FuturesUnordered<A>,
  /// The newest request.
  last: Option<u64>,
  stage: Stage,
  /// Answers that broke off, and whose last bytes QUIC has sent since.
  broken: Vec<SendStream>,
  worked: Instant,
  idle: Duration,
  alarm: Option<Pin<Box<Sleep>>>,
}

impl<F: Future<Output = ()>, A> Serving<F, A> {
  /// Two goodbyes (RFC 9114, section 5.2): the first one still lets in what the client sent before
  /// it heard of it.
  fn say_goodbye(&mut self, control: &mut SendStream, round_trip: Duration) {
    let end = if self.stage == Stage::Open {
      let round_trip = round_trip.clamp(Duration::from_millis(25), Duration::from_secs(1));
      self.stage = Stage::Goodbye(Instant::now() + round_trip * 2);
      NO_END
    } else {
      self.stage = Stage::Closed;
      self.last.map_or(0, |last| last + 4)
    };
    let mut number = BytesMut::new();
    varint::put(&mut number, end);
    let mut words = BytesMut::new();
    frame(GOODBYE, &number, &mut words);
    // If there is no room for so little, the client doesn't listen anyway.
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let _ = pin!(control.write_all(&words)).poll(&mut cx);
  }

  fn next_look(&self) -> Option<Instant> {
    match self.stage {
      Stage::Goodbye(end) => Some(end),
      Stage::Open if self.requests.is_empty() => Some(self.worked + self.idle),
      _ => None,
    }
  }

  fn poll_alarm(&mut self, cx: &mut Context<'_>) -> Poll<()> {
    let Some(next) = self.next_look() else {
      return Poll::Pending;
    };
    let alarm = self
      .alarm
      .get_or_insert_with(|| Box::pin(sleep_until(next)));
    if alarm.deadline() > next {
      alarm.as_mut().reset(next);
    }
    while alarm.as_mut().poll(cx).is_ready() {
      if Instant::now() >= next {
        return Poll::Ready(());
      }
      // It rang too early, because something has happened in the meantime.
      alarm.as_mut().reset(next);
    }
    Poll::Pending
  }

  fn look(&mut self, control: &mut SendStream, round_trip: Duration) {
    if self.next_look().is_some_and(|next| Instant::now() >= next) {
      self.say_goodbye(control, round_trip);
    }
  }
}

/// Reads the head of a request. `None`: there is nothing to answer.
async fn begin(
  send: SendStream,
  receive: RecvStream,
  shared: Arc<Shared>,
  limits: Limits,
) -> Option<(Head, Stream)> {
  let mut incoming = Incoming::new(receive);
  let end = Instant::now() + limits.head;
  let mut fields = Fields::new(LARGEST_HEAD);
  let read = poll_fn(|cx| incoming.poll_head(cx, &mut fields));
  let read = timeout_at(end, read).await;
  let mut stream = Stream::new(send, incoming, shared);
  match read {
    Ok(Ok(())) => {}
    Ok(Err(Broken::Connection(code))) => {
      stream.close(code);
      return None;
    }
    Ok(Err(Broken::Request(code))) => {
      stream.end(code);
      return None;
    }
    Ok(Err(Broken::Off)) => {
      stream.has_left = true;
      return None;
    }
    Err(_) => return None,
  }
  let Ok(head) = Head::read(&fields) else {
    stream.end(Code::H3_MESSAGE_ERROR);
    return None;
  };
  if fields.is_too_long() {
    let nothing = [("content-length", &b"0"[..])];
    let _ = stream.head(431, nothing.into_iter(), true);
    let _ = poll_fn(|cx| stream.poll_data(cx, &[], true)).await;
    return None;
  }
  let wanted = head.fields.iter().find(|(name, _)| *name == b"priority");
  if let Some(urgency) = wanted.and_then(|(_, wanted)| urgency(wanted)) {
    stream.prefer(urgency);
  }
  stream.expect_length(head.length);
  if head.length.is_none() {
    // For `GET` and the like it waits: they have no body, but the packet that says so may come later.
    let is_safe = head.method.is_safe() && head.method != Method::CONNECT;
    let start = poll_fn(|cx| match stream.poll_start(cx) {
      Poll::Pending if !is_safe => Poll::Ready(()),
      other => other,
    });
    if timeout_at(end, start).await.is_err() {
      stream.end(Code::H3_MESSAGE_ERROR);
      return None;
    }
  }
  Some((head, stream))
}

/// Which streams the client has opened already. There is one of each.
#[derive(Default)]
struct Known(Mutex<[bool; 4]>);

impl Known {
  fn open(&self, kind: u64) -> Result<(), Code> {
    let mut known = self.0.lock().unwrap_or_else(PoisonError::into_inner);
    let place = usize::try_from(kind)
      .ok()
      .and_then(|kind| known.get_mut(kind));
    match place {
      Some(is_open) if !*is_open => {
        *is_open = true;
        Ok(())
      }
      _ => Err(Code::H3_STREAM_CREATION_ERROR),
    }
  }
}

/// Listens to a stream that only the client talks on. `Err`: the connection has to end.
async fn hear_aside<S: Source>(stream: S, known: &Known) -> Result<(), Code> {
  let mut pieces = Pieces::new(stream);
  let Ok(kind) = poll_fn(|cx| pieces.poll_number(cx)).await else {
    return Ok(());
  };
  match kind {
    CONTROL => {
      known.open(kind)?;
      hear_control(&mut pieces).await
    }
    PUSH => Err(Code::H3_STREAM_CREATION_ERROR),
    ENCODER | DECODER => {
      known.open(kind)?;
      // There is nothing to remember, so nothing on it matters.
      while poll_fn(|cx| pieces.poll_skip(cx)).await.is_ok() {}
      Err(Code::H3_CLOSED_CRITICAL_STREAM)
    }
    _ => {
      // Clients open such streams to find out if we can live with it.
      pieces.stop(Code::H3_STREAM_CREATION_ERROR);
      Ok(())
    }
  }
}

async fn hear_control<S: Source>(pieces: &mut Pieces<S>) -> Result<(), Code> {
  let closed = |_| Code::H3_CLOSED_CRITICAL_STREAM;
  let mut has_settings = false;
  loop {
    let kind = poll_fn(|cx| pieces.poll_number(cx)).await.map_err(closed)?;
    let length = poll_fn(|cx| pieces.poll_number(cx)).await.map_err(closed)?;
    if !has_settings && kind != SETTINGS {
      return Err(Code::H3_MISSING_SETTINGS);
    }
    match kind {
      SETTINGS if has_settings => return Err(Code::H3_FRAME_UNEXPECTED),
      SETTINGS | GOODBYE | CANCEL_PUSH | MAX_PUSH => {
        let length = usize::try_from(length).ok();
        let length = length.filter(|length| *length <= LARGEST_SETTINGS);
        let length = length.ok_or(Code::H3_EXCESSIVE_LOAD)?;
        let content = poll_fn(|cx| pieces.poll_exactly(cx, length));
        let content = content.await.map_err(closed)?;
        if kind == SETTINGS {
          check_settings(&content)?;
          has_settings = true;
        }
      }
      // They belong on other streams, or are from HTTP/2.
      0 | 1 | 2 | 5 | 6 | 8 | 9 => return Err(Code::H3_FRAME_UNEXPECTED),
      _ => {
        let mut left = length;
        while left > 0 {
          let skip = poll_fn(|cx| pieces.poll_some(cx, left));
          left -= skip.await.map_err(closed)?.len() as u64;
        }
      }
    }
  }
}

/// Nothing in them changes what we do, but they have to be right.
fn check_settings(content: &Bytes) -> Result<(), Code> {
  let mut rest = &content[..];
  let mut names = Vec::new();
  while !rest.is_empty() {
    let setting = varint::take(&mut rest).zip(varint::take(&mut rest));
    let (name, _) = setting.ok_or(Code::H3_FRAME_ERROR)?;
    // These four are from HTTP/2.
    if matches!(name, 2..=5) || names.contains(&name) {
      return Err(Code::H3_SETTINGS_ERROR);
    }
    names.push(name);
  }
  Ok(())
}

/// For `fuzz/`: listens to such a stream. The first number says what kind it is.
#[cfg(fuzzing)]
pub async fn try_aside(source: impl Source) {
  let _ = hear_aside(source, &Known::default()).await;
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::reading::tests::Cut;

  /// What becomes of a connection whose client says this on a stream of its own.
  async fn hear(says: &[u8]) -> Result<(), Code> {
    let whole = hear_aside(Cut::new(says, says.len()), &Known::default()).await;
    let cut = hear_aside(Cut::new(says, 1), &Known::default()).await;
    assert_eq!(whole, cut, "{says:?}");
    whole
  }

  #[tokio::test]
  async fn the_control_stream_starts_with_settings_and_stays() {
    // The end of the test input is always the one error in what is right.
    let closed = Err(Code::H3_CLOSED_CRITICAL_STREAM);
    assert_eq!(hear(&first_words()).await, closed);
    // An unknown frame, a goodbye, and a limit for pushes.
    assert_eq!(
      hear(&[0, 4, 0, 33, 2, 9, 9, 7, 1, 0, 13, 1, 5]).await,
      closed
    );
    assert_eq!(hear(&[0, 4, 2, 6]).await, closed);
    assert_eq!(hear(&[0, 7, 1, 0]).await, Err(Code::H3_MISSING_SETTINGS));
    let unexpected = Err(Code::H3_FRAME_UNEXPECTED);
    assert_eq!(hear(&[0, 4, 0, 4, 0]).await, unexpected);
    for kind in [0, 1, 2, 5, 6, 8, 9] {
      assert_eq!(hear(&[0, 4, 0, kind, 0]).await, unexpected);
    }
    let too_long = hear(&[0, 4, 0x80, 1, 0, 0]).await;
    assert_eq!(too_long, Err(Code::H3_EXCESSIVE_LOAD));
  }

  #[tokio::test]
  async fn other_streams_may_say_anything_except_for_pushes() {
    assert_eq!(hear(&[0x21, 1, 2, 3]).await, Ok(()));
    assert_eq!(hear(&[]).await, Ok(()));
    assert_eq!(hear(&[1, 0]).await, Err(Code::H3_STREAM_CREATION_ERROR));
    let closed = Err(Code::H3_CLOSED_CRITICAL_STREAM);
    assert_eq!(hear(&[2, 0x20]).await, closed);
    assert_eq!(hear(&[3]).await, closed);
  }

  #[test]
  fn begins_with_its_settings() {
    let words = first_words();
    assert_eq!(&words[..], [0, 4, 7, 6, 0x80, 1, 0, 0, 8, 1]);
    assert_eq!(check_settings(&words.freeze().slice(3..)), Ok(()));
  }

  #[test]
  fn refuses_settings_of_http2_and_those_that_come_twice() {
    let check = |content: &'static [u8]| check_settings(&Bytes::from_static(content));
    assert_eq!(check(&[6, 1, 1, 0, 33, 5]), Ok(()));
    assert_eq!(check(&[]), Ok(()));
    for name in 2..=5 {
      let content = Bytes::from(vec![name, 1]);
      assert_eq!(check_settings(&content), Err(Code::H3_SETTINGS_ERROR));
    }
    assert_eq!(check(&[6, 1, 6, 1]), Err(Code::H3_SETTINGS_ERROR));
    assert_eq!(check(&[6]), Err(Code::H3_FRAME_ERROR));
    assert_eq!(check(&[6, 0x40]), Err(Code::H3_FRAME_ERROR));
  }

  #[test]
  fn there_is_one_control_stream() {
    let known = Known::default();
    assert_eq!(known.open(CONTROL), Ok(()));
    assert_eq!(known.open(ENCODER), Ok(()));
    assert_eq!(known.open(CONTROL), Err(Code::H3_STREAM_CREATION_ERROR));
  }
}
