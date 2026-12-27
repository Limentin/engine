use std::fmt;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use h3::error::Code;
use h3::server::RequestStream;
use http::response::Parts;
use http::{HeaderName, HeaderValue, Method, Response, header};
use http_body::Body as _;
use http_body_util::BodyExt;
use tokio::time::timeout;

use crate::body::{Body, BoxError};
use crate::transport::Sender;

/// They are about one connection of HTTP/1, and make an answer invalid here.
pub const FOR_HTTP1: [HeaderName; 5] = [
  header::CONNECTION,
  HeaderName::from_static("keep-alive"),
  HeaderName::from_static("proxy-connection"),
  header::TRANSFER_ENCODING,
  header::UPGRADE,
];

/// The head of an answer as HTTP/3 wants it.
pub fn prepare(head: &mut Parts, length: Option<u64>, method: &Method) {
  for name in &FOR_HTTP1 {
    head.headers.remove(name);
  }
  if !head.headers.contains_key(header::DATE)
    && let Ok(now) = HeaderValue::from_str(&httpdate::fmt_http_date(SystemTime::now()))
  {
    head.headers.insert(header::DATE, now);
  }
  let has_body = !matches!(head.status.as_u16(), 100..=199 | 204 | 304);
  if let Some(length) = length
    && has_body
    // The answer to HEAD has no body, but another request would get one.
    && (length > 0 || *method != Method::HEAD)
    && !head.headers.contains_key(header::CONTENT_LENGTH)
  {
    head.headers.insert(header::CONTENT_LENGTH, length.into());
  }
}

/// In the extensions of an answer that nobody shall get: the request ends without one.
#[derive(Clone, Copy, Debug)]
pub struct Silence;

impl fmt::Display for Silence {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("there is no answer")
  }
}

impl std::error::Error for Silence {}

/// Sends an answer. A client that takes nothing for `idle` is given up.
pub async fn send(
  stream: &mut RequestStream<Sender, Bytes>,
  response: Response<Body>,
  method: &Method,
  idle: Duration,
) -> Result<(), BoxError> {
  if response.extensions().get::<Silence>().is_some() {
    stream.stop_stream(Code::H3_REQUEST_REJECTED);
    return Ok(());
  }
  let (mut head, mut body) = response.into_parts();
  prepare(&mut head, body.size_hint().exact(), method);
  timeout(idle, stream.send_response(Response::from_parts(head, ()))).await??;
  if !body.is_end_stream() && *method != Method::HEAD {
    while let Some(frame) = body.frame().await {
      match frame?.into_data() {
        Ok(data) if data.is_empty() => {}
        Ok(data) => timeout(idle, stream.send_data(data)).await??,
        Err(frame) => {
          if let Ok(trailers) = frame.into_trailers() {
            timeout(idle, stream.send_trailers(trailers)).await??;
            break;
          }
        }
      }
    }
  }
  timeout(idle, stream.finish()).await??;
  Ok(())
}

#[cfg(test)]
mod tests {
  use http::StatusCode;

  use super::*;

  fn prepared(status: StatusCode, length: Option<u64>, method: &Method) -> Parts {
    let answer = Response::builder()
      .status(status)
      .header("connection", "close")
      .header("transfer-encoding", "chunked")
      .header("x-own", "1");
    let (mut head, ()) = answer.body(()).expect("an answer").into_parts();
    prepare(&mut head, length, method);
    head
  }

  #[test]
  fn an_answer_loses_what_is_only_for_http1() {
    let head = prepared(StatusCode::OK, Some(3), &Method::GET);
    let mut names: Vec<_> = head.headers.keys().map(HeaderName::as_str).collect();
    names.sort_unstable();
    assert_eq!(names, ["content-length", "date", "x-own"]);
  }

  #[test]
  fn an_answer_says_its_length_only_if_it_has_one() {
    let length = |status, length, method: &Method| {
      let head = prepared(status, length, method);
      head.headers.get(header::CONTENT_LENGTH).cloned()
    };
    assert_eq!(
      length(StatusCode::OK, Some(0), &Method::GET),
      Some(0.into())
    );
    assert_eq!(length(StatusCode::OK, None, &Method::GET), None);
    assert_eq!(length(StatusCode::OK, Some(0), &Method::HEAD), None);
    assert_eq!(length(StatusCode::NO_CONTENT, Some(0), &Method::GET), None);
  }
}
