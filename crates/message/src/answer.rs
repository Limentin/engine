//! The way back to a client that can have many requests at the same time.

use std::error::Error;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::{Duration, SystemTime};

use bytes::{Buf, Bytes, BytesMut};
use http::{HeaderMap, Method, Response, Version, header};
use http_body::Body;
use tokio::time::timeout;

use crate::head::is_for_http1;

pub type BoxError = Box<dyn Error + Send + Sync>;

/// One request of a client. Dropping it before the answer is over ends the request without one.
pub trait ToClient: Send {
  const VERSION: Version;
  /// Whether it keeps what it sends, so that it is better to give it the memory too.
  const KEEPS: bool = false;
  type Body: Body<Data = Bytes, Error = BoxError> + Send + 'static;

  /// What the client sends after the head. There is only one.
  fn body(&mut self) -> Self::Body;

  /// Takes the body once all of it is there. `None`: it has trailers, or more than `most` bytes.
  /// Then everything is still there for [`ToClient::body`].
  fn poll_whole(&mut self, cx: &mut Context<'_>, most: usize) -> Poll<Option<BytesMut>>;

  /// Ready when the client doesn't want an answer any more.
  fn poll_left(&mut self, cx: &mut Context<'_>) -> Poll<()>;

  /// Sends the head of the answer. Names may have capital letters. `is_all`: there is no
  /// body, and only [`ToClient::poll_data`] with nothing follows.
  ///
  /// # Errors
  /// When the client is gone.
  fn head<'a>(
    &mut self,
    status: u16,
    fields: impl Iterator<Item = (&'a str, &'a [u8])>,
    is_all: bool,
  ) -> io::Result<()>;

  /// Sends a piece of the body, as much as the client takes. The last call of every answer has
  /// `is_last`. When one has to wait, the next one must be for the same piece. With nothing before the
  /// end, it only sends what waits for company, such as the head.
  fn poll_data(
    &mut self,
    cx: &mut Context<'_>,
    data: &[u8],
    is_last: bool,
  ) -> Poll<io::Result<usize>>;

  /// The same for bytes that may stay with the client's connection until it has them, which saves
  /// a copy. What is sent is taken off `data`.
  fn poll_bytes(
    &mut self,
    cx: &mut Context<'_>,
    data: &mut Bytes,
    is_last: bool,
  ) -> Poll<io::Result<()>> {
    let sent = ready!(self.poll_data(cx, data, is_last))?;
    data.advance(sent.min(data.len()));
    Poll::Ready(Ok(()))
  }

  /// Sends what comes after the body. Here too, a last call with nothing has to follow.
  ///
  /// # Errors
  /// When the client is gone.
  fn trailers(&mut self, trailers: &HeaderMap) -> io::Result<()>;

  /// Ends the request without an answer, and says that nothing has happened to it.
  fn refuse(&mut self) {}
}

/// Sends a whole answer to a request with this method. A client that takes nothing for `idle` is
/// given up.
///
/// # Errors
/// When the client is gone, or when the body breaks off.
pub async fn answer<B>(
  client: &mut impl ToClient,
  response: Response<B>,
  method: &Method,
  idle: Duration,
) -> Result<(), BoxError>
where
  B: Body<Data = Bytes, Error = BoxError> + Unpin,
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
  client.head(status, sent.chain(own), is_all)?;
  let mut is_over = is_all;
  let mut has_sent_head = false;
  while !is_over
    && let Some(frame) = poll_fn(|cx| {
      let next = Pin::new(&mut body).poll_frame(cx);
      if next.is_pending() && !std::mem::replace(&mut has_sent_head, true) {
        // The client may wait for it before it says more. If it is gone, the next piece finds out.
        let _ = client.poll_data(cx, &[], false);
      }
      next
    })
    .await
  {
    match frame?.into_data() {
      Ok(data) => {
        let is_last = body.is_end_stream();
        let has_some = !data.is_empty();
        let mut left = data;
        while !left.is_empty() {
          timeout(
            idle,
            poll_fn(|cx| client.poll_bytes(cx, &mut left, is_last)),
          )
          .await??;
        }
        if is_last && has_some {
          return Ok(());
        }
      }
      Err(frame) => {
        if let Ok(trailers) = frame.into_trailers() {
          client.trailers(&trailers)?;
          is_over = true;
        }
      }
    }
  }
  timeout(idle, poll_fn(|cx| client.poll_data(cx, &[], true))).await??;
  Ok(())
}
