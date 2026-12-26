//! Bodies pass through piece by piece. Nothing here keeps a whole one.

use std::error::Error;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;
use http_body_util::combinators::UnsyncBoxBody;
use tokio::time::{Instant, Sleep, sleep};

type BoxError = Box<dyn Error + Send + Sync>;

/// Any body on its way through the gateway.
pub type Body = UnsyncBoxBody<Bytes, BoxError>;

/// Whether a body moved since the last look.
#[derive(Clone, Default)]
pub struct Progress(Arc<AtomicBool>);

impl Progress {
  #[must_use]
  pub fn since_last_look(&self) -> bool {
    self.0.swap(false, Ordering::Relaxed)
  }
}

/// The same body, which reports each piece that passes.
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
    let frame = ready!(Pin::new(&mut self.body).poll_frame(cx));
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
