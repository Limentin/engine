//! One connection from its first byte to its last. One task does everything for it: it reads what
//! came, goes on with every request that can go on, and then sends all that they have to say
//! together. Most of the time of a gateway goes into talking to the system, and so it does that as
//! rarely as possible.

use std::future::poll_fn;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, Stream as _};
use limentin_message::Head;
use limentin_workers::Buffer;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Instant, Sleep, sleep_until, timeout};

use crate::frame::{self, Code, Frame};
use crate::reading::{ALIVE, GOODBYE, PREFACE, Reading, first_words};
use crate::state::{MOST_WAITING, Shared};
use crate::stream::Stream;

/// How long to wait for a client.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
  /// For the head of a request.
  pub head: Duration,
  /// While nothing happens.
  pub idle: Duration,
}

/// Finds clients that are gone without a goodbye.
const PING_EVERY: Duration = Duration::from_secs(20);
const PING_TIMEOUT: Duration = Duration::from_secs(20);
/// How long a client has to hear that the connection will be over.
const GOODBYE_TIMEOUT: Duration = Duration::from_secs(1);
/// To tell a client what it did wrong.
const LAST_WORDS: Duration = Duration::from_secs(1);

/// Where a connection is on its way to the end.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Stage {
  Open,
  /// The client may not know yet that it is over.
  Goodbye(Instant),
  /// Nothing new gets an answer.
  Closed,
}

enum End {
  /// The client is gone, or everything has been said.
  Over,
  /// It broke the rules.
  Wrong(Code),
}

struct Connection<F> {
  shared: Arc<Shared>,
  buffer: Buffer,
  reading: Reading,
  requests: FuturesUnordered<F>,
  limits: Limits,
  stage: Stage,
  has_preface: bool,
  begun: Instant,
  /// When the client last said something, and when we last had something to do.
  heard: Instant,
  worked: Instant,
  /// We asked whether it is still there.
  has_asked: bool,
  alarm: Option<Pin<Box<Sleep>>>,
}

/// Answers the requests of a client until it goes, does nothing for a long time, or `leave` is
/// ready. Then the open requests still finish.
pub async fn serve<S, H, F>(stream: S, limits: Limits, leave: impl Future<Output = ()>, answer: H)
where
  S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
  H: Fn(Head, Stream) -> F,
  F: Future<Output = ()>,
{
  let shared = Arc::new(Shared::new(Box::new(stream)));
  shared.lock().out.add(&first_words());
  let now = Instant::now();
  let mut connection = Connection {
    shared: Arc::clone(&shared),
    buffer: Buffer::large(),
    reading: Reading::default(),
    requests: FuturesUnordered::new(),
    limits,
    stage: Stage::Open,
    has_preface: false,
    begun: now,
    heard: now,
    worked: now,
    has_asked: false,
    alarm: None,
  };
  let mut leave = pin!(leave);
  let end = poll_fn(|cx| connection.poll(cx, leave.as_mut(), &answer)).await;
  let last = connection.reading.last;
  // Nobody may write any more.
  drop(connection);
  let last_words = async {
    if let End::Wrong(code) = end {
      shared.lock().goodbye(last, code);
    }
    let _ = poll_fn(|cx| shared.lock().poll_send(cx)).await;
    let _ = poll_fn(|cx| shared.lock().poll_close(cx)).await;
  };
  let _ = timeout(LAST_WORDS, last_words).await;
}

impl crate::state::State {
  fn goodbye(&mut self, last: u32, code: Code) {
    let [a, b, c, d] = last.to_be_bytes();
    let [e, f, g, h] = (code as u32).to_be_bytes();
    self.frame(frame::GOODBYE, 0, 0, &[a, b, c, d, e, f, g, h]);
  }
}

impl<F: Future<Output = ()>> Connection<F> {
  fn poll<H>(
    &mut self,
    cx: &mut Context<'_>,
    leave: Pin<&mut impl Future<Output = ()>>,
    answer: &H,
  ) -> Poll<End>
  where
    H: Fn(Head, Stream) -> F,
  {
    if self.stage == Stage::Open && leave.poll(cx).is_ready() {
      self.say_goodbye();
    }
    loop {
      self.shared.lock().is_awake = true;
      let mut has_moved = false;
      match self.poll_hear(cx) {
        Poll::Ready(Ok(())) => {
          has_moved = true;
          if let Err(code) = self.understand(answer) {
            return Poll::Ready(End::Wrong(code));
          }
        }
        Poll::Ready(Err(end)) => return Poll::Ready(end),
        Poll::Pending => {}
      }
      while let Poll::Ready(Some(())) = Pin::new(&mut self.requests).poll_next(cx) {
        has_moved = true;
      }
      let sent = self.shared.lock().poll_send(cx);
      if let Poll::Ready(Err(_)) = sent {
        return Poll::Ready(End::Over);
      }
      let is_over = self.stage == Stage::Closed || self.reading.is_leaving;
      if is_over && self.requests.is_empty() && sent.is_ready() {
        return Poll::Ready(End::Over);
      }
      if has_moved {
        self.worked = Instant::now();
        continue;
      }
      if self.poll_alarm(cx).is_ready() {
        match self.look(Instant::now()) {
          Some(end) => return Poll::Ready(end),
          None => continue,
        }
      }
      return Poll::Pending;
    }
  }

  /// Reads what came. A client that doesn't take what we say isn't heard either.
  fn poll_hear(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), End>> {
    let mut state = self.shared.lock();
    if state.out.bytes().len() >= MOST_WAITING {
      return Poll::Pending;
    }
    // A frame that isn't whole always finds room for its rest.
    self
      .buffer
      .make_room(PREFACE.len() + frame::HEAD + frame::LARGEST);
    match state.poll_read(cx, &mut self.buffer) {
      Poll::Ready(Ok(1..)) => {
        self.heard = Instant::now();
        self.has_asked = false;
        Poll::Ready(Ok(()))
      }
      Poll::Ready(_) => Poll::Ready(Err(End::Over)),
      Poll::Pending => {
        self.buffer.let_go();
        Poll::Pending
      }
    }
  }

  fn understand<H>(&mut self, answer: &H) -> Result<(), Code>
  where
    H: Fn(Head, Stream) -> F,
  {
    if !self.has_preface {
      let bytes = self.buffer.bytes();
      let length = bytes.len().min(PREFACE.len());
      if bytes.get(..length) != PREFACE.get(..length) {
        return Err(Code::Protocol);
      }
      if length < PREFACE.len() {
        return Ok(());
      }
      self.buffer.used(length);
      self.has_preface = true;
    }
    let mut state = self.shared.lock();
    while let Some(frame) = Frame::read(self.buffer.bytes())? {
      let size = frame::HEAD + frame.payload.len();
      let news = self.reading.take(&frame, &mut state)?;
      self.buffer.used(size);
      if let Some((id, head)) = news.request {
        let stream = Stream::new(Arc::clone(&self.shared), id);
        self.requests.push(answer(head, stream));
      }
      if news.has_heard_goodbye && matches!(self.stage, Stage::Goodbye(_)) {
        self.stage = Stage::Closed;
        self.reading.is_closed = true;
        state.goodbye(self.reading.last, Code::Nothing);
      }
    }
    Ok(())
  }

  /// Tells the client that it has to go. What it sent before it heard of it still gets an answer.
  fn say_goodbye(&mut self) {
    let mut state = self.shared.lock();
    state.goodbye(0x7fff_ffff, Code::Nothing);
    state.frame(frame::PING, 0, 0, &GOODBYE);
    self.stage = Stage::Goodbye(Instant::now() + GOODBYE_TIMEOUT);
  }

  /// When somebody has to look again, whatever happens.
  fn next_look(&self) -> Instant {
    let mut next = self.heard
      + if self.has_asked {
        PING_TIMEOUT
      } else {
        PING_EVERY
      };
    if !self.has_preface {
      next = next.min(self.begun + self.limits.head);
    }
    if let Some(since) = self.reading.waits_since() {
      next = next.min(since + self.limits.head);
    }
    match self.stage {
      Stage::Goodbye(end) => next = next.min(end),
      Stage::Open if self.requests.is_empty() => next = next.min(self.worked + self.limits.idle),
      _ => {}
    }
    next
  }

  fn poll_alarm(&mut self, cx: &mut Context<'_>) -> Poll<()> {
    let next = self.next_look();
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

  /// Something has taken too long.
  fn look(&mut self, now: Instant) -> Option<End> {
    let is_silent = !self.has_preface && now >= self.begun + self.limits.head;
    if is_silent || self.reading.is_late(now, self.limits.head) {
      return Some(End::Over);
    }
    let is_idle = self.requests.is_empty() && now >= self.worked + self.limits.idle;
    match self.stage {
      Stage::Goodbye(end) if now >= end => {
        self.stage = Stage::Closed;
        self.reading.is_closed = true;
        self.shared.lock().goodbye(self.reading.last, Code::Nothing);
      }
      Stage::Open if is_idle => self.say_goodbye(),
      _ => {}
    }
    if self.has_asked && now >= self.heard + PING_TIMEOUT {
      return Some(End::Over);
    }
    if !self.has_asked && now >= self.heard + PING_EVERY {
      self.has_asked = true;
      // The next look counts from here.
      self.heard = now;
      self.shared.lock().frame(frame::PING, 0, 0, &ALIVE);
    }
    None
  }
}
