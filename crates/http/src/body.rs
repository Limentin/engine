//! Bodies pass through piece by piece. Nothing here keeps a whole one.

use std::error::Error;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, LengthLimitError};
use limentin_message::clean_trailers;
use tokio::time::{Instant, Sleep, sleep};

type BoxError = Box<dyn Error + Send + Sync>;

/// Any body on its way through the gateway.
pub type Body = UnsyncBoxBody<Bytes, BoxError>;

/// A body that is there already.
#[must_use]
pub fn full(bytes: impl Into<Bytes>) -> Body {
  Full::new(bytes.into())
    .map_err(|never| match never {})
    .boxed_unsync()
}

/// Whether a body moved since the last look.
#[derive(Clone, Default)]
pub struct Progress(Arc<AtomicBool>);

impl Progress {
  #[must_use]
  pub fn since_last_look(&self) -> bool {
    self.0.swap(false, Ordering::Relaxed)
  }
}

/// The same body on its way to a server, which reports each piece that passes. Headers after it
/// are only those that may be there.
pub fn track<B>(body: B) -> (Body, Progress)
where
  B: HttpBody<Data = Bytes> + Send + Unpin + 'static,
  B::Error: Into<BoxError>,
{
  let progress = Progress::default();
  (
    Tracked {
      body,
      progress: progress.clone(),
    }
    .boxed_unsync(),
    progress,
  )
}

struct Tracked<B> {
  body: B,
  progress: Progress,
}

impl<B> HttpBody for Tracked<B>
where
  B: HttpBody<Data = Bytes> + Unpin,
  B::Error: Into<BoxError>,
{
  type Data = Bytes;
  type Error = BoxError;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
    let mut frame = ready!(Pin::new(&mut self.body).poll_frame(cx));
    if let Some(Ok(frame)) = &mut frame
      && let Some(trailers) = frame.trailers_mut()
    {
      clean_trailers(trailers);
    }
    self.progress.0.store(true, Ordering::Relaxed);
    Poll::Ready(frame.map(|frame| frame.map_err(Into::into)))
  }

  fn is_end_stream(&self) -> bool {
    self.body.is_end_stream()
  }

  fn size_hint(&self) -> SizeHint {
    self.body.size_hint()
  }
}

/// Whether a body was longer than allowed.
#[derive(Clone, Debug, Default)]
pub struct TooLong(Arc<AtomicBool>);

impl TooLong {
  #[must_use]
  pub fn happened(&self) -> bool {
    self.0.load(Ordering::Relaxed)
  }
}

/// The same body, which fails as soon as it has more than `most` bytes.
#[must_use]
pub fn limit_size(body: Body, most: u64) -> (Body, TooLong) {
  let too_long = TooLong::default();
  let seen = too_long.clone();
  let most = usize::try_from(most).unwrap_or(usize::MAX);
  let body = http_body_util::Limited::new(body, most).map_err(move |error| {
    if error.is::<LengthLimitError>() {
      seen.0.store(true, Ordering::Relaxed);
    }
    error
  });
  (body.boxed_unsync(), too_long)
}

/// The same body, which fails if the next piece takes longer than `limit`. The time in which nobody
/// asks for a piece, because the reader is slow, doesn't count.
pub fn limit_idle<B>(body: B, limit: Duration) -> Body
where
  B: HttpBody<Data = Bytes> + Send + Unpin + 'static,
  B::Error: Into<BoxError>,
{
  Limited {
    body,
    limit,
    waiting: false,
    timer: Box::pin(sleep(limit)),
  }
  .boxed_unsync()
}

struct Limited<B> {
  body: B,
  limit: Duration,
  waiting: bool,
  timer: Pin<Box<Sleep>>,
}

impl<B> HttpBody for Limited<B>
where
  B: HttpBody<Data = Bytes> + Unpin,
  B::Error: Into<BoxError>,
{
  type Data = Bytes;
  type Error = BoxError;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
    if let Poll::Ready(frame) = Pin::new(&mut self.body).poll_frame(cx) {
      self.waiting = false;
      return Poll::Ready(frame.map(|frame| frame.map_err(Into::into)));
    }
    if !self.waiting {
      self.waiting = true;
      let end = Instant::now() + self.limit;
      self.timer.as_mut().reset(end);
    }
    ready!(self.timer.as_mut().poll(cx));
    Poll::Ready(Some(Err(
      "the backend stopped in the middle of its answer".into(),
    )))
  }

  fn is_end_stream(&self) -> bool {
    self.body.is_end_stream()
  }

  fn size_hint(&self) -> SizeHint {
    self.body.size_hint()
  }
}

/// The same body, which rests after each piece for as long as `pause` says about its length.
pub fn slow_down(body: Body, pause: impl Fn(usize) -> Duration + Send + Unpin + 'static) -> Body {
  Slowed {
    body,
    pause,
    timer: None,
  }
  .boxed_unsync()
}

struct Slowed<F> {
  body: Body,
  pause: F,
  timer: Option<Pin<Box<Sleep>>>,
}

impl<F: Fn(usize) -> Duration + Unpin> HttpBody for Slowed<F> {
  type Data = Bytes;
  type Error = BoxError;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
    if let Some(timer) = &mut self.timer {
      ready!(timer.as_mut().poll(cx));
      self.timer = None;
    }
    let frame = ready!(Pin::new(&mut self.body).poll_frame(cx));
    if let Some(Ok(frame)) = &frame
      && let Some(data) = frame.data_ref()
    {
      let pause = (self.pause)(data.len());
      if !pause.is_zero() {
        self.timer = Some(Box::pin(sleep(pause)));
      }
    }
    Poll::Ready(frame)
  }

  fn is_end_stream(&self) -> bool {
    self.body.is_end_stream()
  }

  fn size_hint(&self) -> SizeHint {
    self.body.size_hint()
  }
}

/// The same body, which keeps `value` until the body ends or is thrown away.
pub fn hold<T: Send + Unpin + 'static>(body: Body, value: T) -> Body {
  Holding {
    body,
    value: Some(value),
  }
  .boxed_unsync()
}

struct Holding<T> {
  body: Body,
  value: Option<T>,
}

impl<T: Unpin> HttpBody for Holding<T> {
  type Data = Bytes;
  type Error = BoxError;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
    let frame = ready!(Pin::new(&mut self.body).poll_frame(cx));
    if frame.is_none() || self.body.is_end_stream() {
      self.value = None;
    }
    Poll::Ready(frame)
  }

  fn is_end_stream(&self) -> bool {
    self.body.is_end_stream()
  }

  fn size_hint(&self) -> SizeHint {
    self.body.size_hint()
  }
}

/// A body that can be sent again, as long as nobody has read from it.
#[derive(Clone)]
pub struct Untouched(Arc<Mutex<Option<Body>>>);

impl Untouched {
  #[must_use]
  pub fn new(body: Body) -> Self {
    Self(Arc::new(Mutex::new(Some(body))))
  }

  /// The body for one try. `None` once an earlier try has read from it.
  #[must_use]
  pub fn body(&self) -> Option<Body> {
    let slot = self.0.lock().unwrap_or_else(PoisonError::into_inner);
    let body = slot.as_ref()?;
    let (ended, size) = (body.is_end_stream(), body.size_hint());
    Some(
      Lent {
        slot: self.clone(),
        body: None,
        ended,
        size,
      }
      .boxed_unsync(),
    )
  }

  #[must_use]
  pub fn is_untouched(&self) -> bool {
    self
      .0
      .lock()
      .unwrap_or_else(PoisonError::into_inner)
      .is_some()
  }
}

struct Lent {
  slot: Untouched,
  /// Taken out of the slot by the first read.
  body: Option<Body>,
  ended: bool,
  size: SizeHint,
}

impl HttpBody for Lent {
  type Data = Bytes;
  type Error = BoxError;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
    if self.body.is_none() {
      let mut slot = self.slot.0.lock().unwrap_or_else(PoisonError::into_inner);
      let taken = slot.take();
      drop(slot);
      self.body = taken;
    }
    match &mut self.body {
      Some(body) => Pin::new(body).poll_frame(cx),
      None => Poll::Ready(Some(Err("another try has read this body".into()))),
    }
  }

  fn is_end_stream(&self) -> bool {
    self
      .body
      .as_ref()
      .map_or(self.ended, HttpBody::is_end_stream)
  }

  fn size_hint(&self) -> SizeHint {
    self
      .body
      .as_ref()
      .map_or_else(|| self.size, HttpBody::size_hint)
  }
}

#[cfg(test)]
mod tests {
  use http_body_util::Full;

  use super::*;

  fn body(text: &'static str) -> Body {
    Full::from(text).map_err(|e| match e {}).boxed_unsync()
  }

  #[tokio::test]
  async fn nothing_after_a_body_changes_who_or_what_it_is_for() {
    let mut trailers = http::HeaderMap::new();
    for name in ["host", "authorization", "x-checksum"] {
      trailers.insert(name, http::HeaderValue::from_static("1"));
    }
    let body = full("x").with_trailers(async { Some(Ok(trailers)) });
    let (body, _) = track(body.boxed_unsync());
    let whole = body.collect().await.expect("a body");
    let left: Vec<_> = whole.trailers().expect("one").keys().collect();
    assert_eq!(left, ["x-checksum"]);
  }

  #[tokio::test]
  async fn a_body_can_be_sent_again_until_someone_reads_it() {
    let untouched = Untouched::new(body("hello"));
    let first = untouched.body().expect("a body");
    assert_eq!(first.size_hint().exact(), Some(5));
    drop(first);
    let second = untouched.body().expect("still a body");
    let third = untouched.body().expect("still a body");
    let read = second.collect().await.expect("the text").to_bytes();
    assert_eq!(read, "hello");
    assert!(untouched.body().is_none() && !untouched.is_untouched());
    assert!(third.collect().await.is_err(), "never half a body");
  }

  #[tokio::test]
  async fn holds_a_value_until_the_end() {
    let value = Arc::new(());
    let mut held = hold(body("x"), Arc::clone(&value));
    assert_eq!(Arc::strong_count(&value), 2);
    while held.frame().await.is_some() {}
    assert_eq!(Arc::strong_count(&value), 1);
    let held = hold(body("x"), Arc::clone(&value));
    drop(held);
    assert_eq!(Arc::strong_count(&value), 1);
  }
}
