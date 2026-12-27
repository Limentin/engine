//! What somebody who answers a request has in their hands.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use http::{HeaderMap, Version};
use http_body::{Body as HttpBody, Frame, SizeHint};
use limentin_message::{BoxError, ToClient};

use crate::frame::Code;
use crate::state::Shared;

/// The way back to the client. Dropping it before the answer is over ends the request without one.
pub struct Stream {
  shared: Arc<Shared>,
  id: u32,
}

impl Drop for Stream {
  fn drop(&mut self) {
    let mut state = self.shared.lock();
    if state.lines.get(&self.id).is_some_and(|line| !line.is_reset) {
      state.given_up = state.given_up.saturating_sub(1);
    }
    state.close(self.id, Code::Internal);
  }
}

impl Stream {
  pub(crate) fn new(shared: Arc<Shared>, id: u32) -> Self {
    Self { shared, id }
  }
}

impl ToClient for Stream {
  const VERSION: Version = Version::HTTP_2;
  type Body = Body;

  fn body(&mut self) -> Body {
    Body {
      shared: Arc::clone(&self.shared),
      id: self.id,
    }
  }

  fn poll_whole(&mut self, cx: &mut Context<'_>, most: usize) -> Poll<Option<BytesMut>> {
    let mut state = self.shared.lock();
    let Some(line) = state.lines.get_mut(&self.id) else {
      return Poll::Ready(None);
    };
    if line.is_reset || line.inbox.len() > most || line.trailers.is_some() {
      return Poll::Ready(None);
    }
    if !line.is_whole {
      line.wait_to_read(cx);
      return Poll::Pending;
    }
    let body = std::mem::take(&mut line.inbox);
    state.used(body.len());
    Poll::Ready(Some(body))
  }

  fn poll_left(&mut self, cx: &mut Context<'_>) -> Poll<()> {
    let mut state = self.shared.lock();
    match state.lines.get_mut(&self.id) {
      Some(line) if !line.is_reset => {
        line.wait_to_leave(cx);
        Poll::Pending
      }
      _ => Poll::Ready(()),
    }
  }

  fn head<'a>(
    &mut self,
    status: u16,
    fields: impl Iterator<Item = (&'a str, &'a [u8])>,
    is_all: bool,
  ) -> io::Result<()> {
    self.shared.lock().head(self.id, status, fields, is_all)
  }

  fn poll_data(
    &mut self,
    cx: &mut Context<'_>,
    data: &[u8],
    is_last: bool,
  ) -> Poll<io::Result<usize>> {
    self.shared.lock().poll_data(cx, self.id, data, is_last)
  }

  fn trailers(&mut self, trailers: &HeaderMap) -> io::Result<()> {
    self.shared.lock().trailers(self.id, trailers)
  }
}

/// What the client sends after the head of its request.
pub struct Body {
  shared: Arc<Shared>,
  id: u32,
}

impl Drop for Body {
  fn drop(&mut self) {
    let mut state = self.shared.lock();
    let Some(line) = state.lines.get_mut(&self.id) else {
      return;
    };
    line.is_ignored = true;
    let left = std::mem::take(&mut line.inbox).len();
    state.used(left);
  }
}

impl HttpBody for Body {
  type Data = Bytes;
  type Error = BoxError;

  fn poll_frame(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
    let mut state = self.shared.lock();
    let broken_off = || Poll::Ready(Some(Err("the client ended its request".into())));
    let Some(line) = state.lines.get_mut(&self.id) else {
      return broken_off();
    };
    if !line.inbox.is_empty() {
      let data = std::mem::take(&mut line.inbox).freeze();
      state.used_by(self.id, data.len());
      return Poll::Ready(Some(Ok(Frame::data(data))));
    }
    if line.is_whole {
      return Poll::Ready(line.trailers.take().map(Frame::trailers).map(Ok));
    }
    if line.is_reset {
      return broken_off();
    }
    line.wait_to_read(cx);
    Poll::Pending
  }

  fn is_end_stream(&self) -> bool {
    let state = self.shared.lock();
    let line = state.lines.get(&self.id);
    line.is_some_and(|line| line.is_whole && line.inbox.is_empty() && line.trailers.is_none())
  }

  fn size_hint(&self) -> SizeHint {
    let state = self.shared.lock();
    let Some(line) = state.lines.get(&self.id) else {
      return SizeHint::default();
    };
    let there = u64::try_from(line.inbox.len()).unwrap_or(u64::MAX);
    match line.missing {
      Some(missing) => SizeHint::with_exact(missing.saturating_add(there)),
      None if line.is_whole => SizeHint::with_exact(there),
      None => SizeHint::default(),
    }
  }
}
