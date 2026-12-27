//! What somebody who answers a request has in their hands.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use bytes::{Bytes, BytesMut};
use http::{HeaderMap, Method, Response, header};
use http_body::{Body as HttpBody, Frame, SizeHint};
use tokio::time::timeout;

use crate::frame::Code;
use crate::request::is_for_http1;
use crate::state::Shared;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The way back to the client. Dropping it before the answer is over ends the request without one.
pub struct Stream {
  shared: Arc<Shared>,
  id: u32,
  /// Why it ends when it ends without an answer.
  code: Code,
}

impl Drop for Stream {
  fn drop(&mut self) {
    let mut state = self.shared.lock();
    if state.lines.get(&self.id).is_some_and(|line| !line.is_reset) {
      state.given_up = state.given_up.saturating_sub(1);
    }
    state.close(self.id, self.code);
  }
}

impl Stream {
  pub(crate) fn new(shared: Arc<Shared>, id: u32) -> Self {
    Self {
      shared,
      id,
      code: Code::Internal,
    }
  }

  /// What the client sends. There is only one.
  pub fn body(&self) -> Body {
    Body {
      shared: Arc::clone(&self.shared),
      id: self.id,
    }
  }

  /// Takes the body once all of it is there. `None`: it has trailers, or more than `most` bytes.
  /// Then everything is still there for [`Stream::body`].
  pub fn poll_whole(&self, cx: &Context<'_>, most: usize) -> Poll<Option<BytesMut>> {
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

  /// Ready when the client doesn't want an answer any more.
  pub fn poll_left(&self, cx: &Context<'_>) -> Poll<()> {
    let mut state = self.shared.lock();
    match state.lines.get_mut(&self.id) {
      Some(line) if !line.is_reset => {
        line.wait_to_leave(cx);
        Poll::Pending
      }
      _ => Poll::Ready(()),
    }
  }

  /// Sends the head of the answer. `is_all`: nothing follows it.
  pub fn head<'a>(
    &self,
    status: u16,
    fields: impl Iterator<Item = (&'a str, &'a [u8])>,
    is_all: bool,
  ) -> io::Result<()> {
    self.shared.lock().head(self.id, status, fields, is_all)
  }

  /// Sends a piece of the body, as much as the client takes.
  pub fn poll_data(
    &self,
    cx: &mut Context<'_>,
    data: &[u8],
    is_last: bool,
  ) -> Poll<io::Result<usize>> {
    self.shared.lock().poll_data(cx, self.id, data, is_last)
  }

  pub fn trailers(&self, trailers: &HeaderMap) -> io::Result<()> {
    self.shared.lock().trailers(self.id, trailers)
  }

  /// Ends the request without an answer.
  pub fn refuse(mut self) {
    self.code = Code::Refused;
  }

  /// Tells a client that it may send the body that it asked about.
  pub fn go_ahead(&self) -> io::Result<()> {
    self.head(100, std::iter::empty(), false)
  }

  /// Sends a whole answer to a request with this method. A client that takes nothing for `idle` is
  /// given up.
  pub async fn answer<B>(
    self,
    response: Response<B>,
    method: &Method,
    idle: Duration,
  ) -> Result<(), BoxError>
  where
    B: HttpBody<Data = Bytes, Error = BoxError> + Unpin,
  {
    let (parts, mut body) = response.into_parts();
    let (status, headers) = (parts.status.as_u16(), &parts.headers);
    let is_head = *method == Method::HEAD;
    let may_have_body = !matches!(status, 204 | 304);
    let is_all = is_head || !may_have_body || body.is_end_stream();
    // The answer to HEAD has no body, but another request would get one.
    let length = body.size_hint().exact();
    let length = length.filter(|length| may_have_body && (*length > 0 || !is_head));
    let length = length.filter(|_| !headers.contains_key(header::CONTENT_LENGTH));
    let length = length.map(|length| (header::CONTENT_LENGTH, length.to_string()));
    let date = (!headers.contains_key(header::DATE))
      .then(|| (header::DATE, httpdate::fmt_http_date(SystemTime::now())));
    let own = [length, date];
    let own = own.iter().flatten();
    let own = own.map(|(name, value)| (name.as_str(), value.as_bytes()));
    let sent = headers.iter();
    let sent = sent.map(|(name, value)| (name.as_str(), value.as_bytes()));
    let sent = sent.filter(|(name, _)| !is_for_http1(name.as_bytes()));
    self.head(status, sent.chain(own), is_all)?;
    if is_all {
      return Ok(());
    }
    while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
      match frame?.into_data() {
        Ok(data) => {
          let is_last = body.is_end_stream();
          let mut left = &data[..];
          while !left.is_empty() {
            let sent = timeout(idle, poll_fn(|cx| self.poll_data(cx, left, is_last))).await??;
            left = left.get(sent..).unwrap_or_default();
          }
          if is_last && !data.is_empty() {
            return Ok(());
          }
        }
        Err(frame) => {
          if let Ok(trailers) = frame.into_trailers() {
            return Ok(self.trailers(&trailers)?);
          }
        }
      }
    }
    poll_fn(|cx| self.poll_data(cx, &[], true)).await?;
    Ok(())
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
