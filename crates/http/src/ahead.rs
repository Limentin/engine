use std::collections::VecDeque;
use std::error::Error;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use http::HeaderMap;
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;

use crate::{Body, full};

type BoxError = Box<dyn Error + Send + Sync>;

/// The start of a body, or all of it.
pub struct Ahead {
  /// The body, as if nobody had read from it.
  pub body: Body,
  /// All of it, unless it was longer than allowed.
  pub whole: Option<Bytes>,
  /// What was read, a little more than allowed if there is more.
  pub start: Bytes,
}

/// Reads up to `most` bytes before the body goes on its way.
///
/// # Errors
/// When the body breaks off.
pub async fn read_ahead(mut body: Body, most: usize) -> Result<Ahead, BoxError> {
  let mut read = BytesMut::new();
  let mut trailers: Option<HeaderMap> = None;
  loop {
    let Some(frame) = body.frame().await else {
      break;
    };
    match frame?.into_data() {
      Ok(data) => read.extend_from_slice(&data),
      Err(frame) => trailers = frame.into_trailers().ok(),
    }
    if read.len() > most {
      let start = read.freeze();
      let frames = VecDeque::from([Frame::data(start.clone())]);
      let body = Joined {
        frames,
        rest: Some(body),
      }
      .boxed_unsync();
      return Ok(Ahead {
        body,
        whole: None,
        start,
      });
    }
  }
  let whole = read.freeze();
  let body = match trailers {
    None => full(whole.clone()),
    Some(trailers) => Joined {
      frames: VecDeque::from([Frame::data(whole.clone()), Frame::trailers(trailers)]),
      rest: None,
    }
    .boxed_unsync(),
  };
  Ok(Ahead {
    body,
    start: whole.clone(),
    whole: Some(whole),
  })
}

/// Some frames, then the rest of a body.
struct Joined {
  frames: VecDeque<Frame<Bytes>>,
  rest: Option<Body>,
}

impl HttpBody for Joined {
  type Data = Bytes;
  type Error = BoxError;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
    if let Some(frame) = self.frames.pop_front() {
      return Poll::Ready(Some(Ok(frame)));
    }
    match &mut self.rest {
      Some(rest) => Pin::new(rest).poll_frame(cx),
      None => Poll::Ready(None),
    }
  }

  fn is_end_stream(&self) -> bool {
    self.frames.is_empty() && self.rest.as_ref().is_none_or(HttpBody::is_end_stream)
  }

  fn size_hint(&self) -> SizeHint {
    let frames = self.frames.iter().filter_map(Frame::data_ref);
    let ready = frames
      .map(|data| u64::try_from(data.len()).unwrap_or(0))
      .sum::<u64>();
    let rest = self
      .rest
      .as_ref()
      .map_or_else(|| SizeHint::with_exact(0), HttpBody::size_hint);
    let mut size = SizeHint::new();
    size.set_lower(ready.saturating_add(rest.lower()));
    if let Some(upper) = rest.upper() {
      size.set_upper(ready.saturating_add(upper));
    }
    size
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn what_was_read_is_still_sent() {
    for (most, is_whole) in [(100, true), (5, true), (4, false), (0, false)] {
      let ahead = read_ahead(full("hello"), most).await.expect("a body");
      assert_eq!(ahead.whole.is_some(), is_whole, "{most}");
      assert_eq!(ahead.body.size_hint().exact(), Some(5));
      let sent = ahead.body.collect().await.expect("a body").to_bytes();
      assert_eq!(sent, "hello");
    }
  }

  #[tokio::test]
  async fn trailers_stay() {
    let mut trailers = HeaderMap::new();
    trailers.insert("a", http::HeaderValue::from_static("b"));
    let body = full("x").with_trailers(async { Some(Ok(trailers)) });
    let ahead = read_ahead(body.boxed_unsync(), 10).await.expect("a body");
    assert_eq!(ahead.whole.as_deref(), Some(b"x".as_slice()));
    let sent = ahead.body.collect().await.expect("a body");
    assert_eq!(sent.trailers().map(HeaderMap::len), Some(1));
  }
}
