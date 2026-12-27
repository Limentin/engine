//! What a gateway has to know about gRPC: how long a call may take, and how to say no.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::{BodyExt, Empty};
use tokio::time::{Instant, Sleep, sleep_until};

use crate::Body;
use crate::fitting::Fields;

const DEADLINE_EXCEEDED: HeaderValue = HeaderValue::from_static("4");

#[must_use]
pub fn is_grpc(headers: &impl Fields) -> bool {
  let mut is_it = false;
  headers.any(&header::CONTENT_TYPE, &mut |kind| {
    let rest = kind.strip_prefix(b"application/grpc");
    // Not `application/grpc-web`, which any HTTP proxy can carry.
    is_it = rest.is_some_and(|rest| matches!(rest.first(), None | Some(b'+' | b';')));
    true
  });
  is_it
}

/// How long the client is willing to wait.
#[must_use]
pub fn grpc_timeout(headers: &HeaderMap) -> Option<Duration> {
  let text = headers.get("grpc-timeout")?.to_str().ok()?;
  let (digits, unit) = text.split_at_checked(text.len().checked_sub(1)?)?;
  if digits.len() > 8 || !digits.bytes().all(|digit| digit.is_ascii_digit()) {
    return None;
  }
  let number: u64 = digits.parse().ok()?;
  Some(match unit {
    "H" => Duration::from_secs(number * 3600),
    "M" => Duration::from_secs(number * 60),
    "S" => Duration::from_secs(number),
    "m" => Duration::from_millis(number),
    "u" => Duration::from_micros(number),
    "n" => Duration::from_nanos(number),
    _ => return None,
  })
}

/// An answer of the gateway itself, in the way that gRPC clients understand.
#[must_use]
pub fn grpc_refusal(status: StatusCode, reason: &str) -> Response<Body> {
  // <https://github.com/grpc/grpc/blob/master/doc/http-grpc-status-mapping.md>
  let code = match status.as_u16() {
    400 => 13,
    401 => 16,
    403 => 7,
    404 => 12,
    504 => 4,
    429 | 502 | 503 => 14,
    _ => 2,
  };
  let mut response = Response::new(Empty::new().map_err(|never| match never {}).boxed_unsync());
  let headers = response.headers_mut();
  headers.insert(
    header::CONTENT_TYPE,
    HeaderValue::from_static("application/grpc"),
  );
  headers.insert("grpc-status", HeaderValue::from(code));
  // A text with `%` or anything outside of ASCII would need an encoding.
  let plain = |byte: u8| (b' '..=b'~').contains(&byte) && byte != b'%';
  if reason.bytes().all(plain)
    && let Ok(reason) = HeaderValue::from_str(reason)
  {
    headers.insert("grpc-message", reason);
  }
  response
}

/// The same body, which ends with the right status when the time of the call is over.
pub fn end_grpc_at(body: Body, end: Instant) -> Body {
  Ending {
    body: Some(body),
    timer: Box::pin(sleep_until(end)),
  }
  .boxed_unsync()
}

struct Ending {
  body: Option<Body>,
  timer: Pin<Box<Sleep>>,
}

impl HttpBody for Ending {
  type Data = Bytes;
  type Error = <Body as HttpBody>::Error;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
    let Some(body) = &mut self.body else {
      return Poll::Ready(None);
    };
    if let Poll::Ready(frame) = Pin::new(body).poll_frame(cx) {
      return Poll::Ready(frame);
    }
    if self.timer.as_mut().poll(cx).is_pending() {
      return Poll::Pending;
    }
    // Dropping it tells the backend to stop.
    self.body = None;
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", DEADLINE_EXCEEDED);
    Poll::Ready(Some(Ok(Frame::trailers(trailers))))
  }

  fn is_end_stream(&self) -> bool {
    self.body.as_ref().is_none_or(HttpBody::is_end_stream)
  }

  fn size_hint(&self) -> SizeHint {
    self
      .body
      .as_ref()
      .map_or_else(|| SizeHint::with_exact(0), HttpBody::size_hint)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  struct Never;

  impl HttpBody for Never {
    type Data = Bytes;
    type Error = <Body as HttpBody>::Error;

    fn poll_frame(
      self: Pin<&mut Self>,
      _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
      Poll::Pending
    }
  }

  fn with(name: &'static str, value: &'static str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(name, HeaderValue::from_static(value));
    headers
  }

  #[test]
  fn knows_grpc_by_its_type() {
    for (kind, expected) in [
      ("application/grpc", true),
      ("application/grpc+proto", true),
      ("application/grpc;charset=x", true),
      ("application/grpc-web", false),
      ("text/plain", false),
    ] {
      assert_eq!(is_grpc(&with("content-type", kind)), expected, "{kind}");
    }
  }

  #[test]
  fn reads_only_valid_timeouts() {
    for (text, expected) in [
      ("2S", Some(Duration::from_secs(2))),
      ("100m", Some(Duration::from_millis(100))),
      ("99999999H", Some(Duration::from_secs(99_999_999 * 3600))),
      ("999999999S", None),
      ("S", None),
      ("", None),
      ("+1S", None),
      ("1x", None),
    ] {
      assert_eq!(
        grpc_timeout(&with("grpc-timeout", text)),
        expected,
        "{text}"
      );
    }
  }

  #[tokio::test]
  async fn a_call_that_takes_too_long_ends_with_a_status() {
    let never = Never.boxed_unsync();
    let end = Instant::now() + Duration::from_millis(10);
    let ended = end_grpc_at(never, end).collect().await.expect("an end");
    let trailers = ended.trailers().expect("trailers");
    assert_eq!(trailers.get("grpc-status"), Some(&DEADLINE_EXCEEDED));
  }
}
