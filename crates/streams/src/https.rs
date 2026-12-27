//! DNS over HTTPS (RFC 8484): a question in a request, and its answer in the answer.

use std::sync::Arc;

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use limentin_base::Name;
use limentin_client::TlsFacts;

use crate::{Between, House, dns};

const MESSAGE: &str = "application/dns-message";
/// Of a question, in bytes. Real ones have less than a tenth of it.
pub const LARGEST_QUESTION: usize = 4096;

/// Why there is no answer from DNS.
type No = (StatusCode, &'static str);

/// Answers the question in a request to the `[[dns]]` with this name.
///
/// # Errors
/// When there is no question in it.
pub async fn answer(
  house: &Arc<dyn House>,
  name: &Name,
  between: Between,
  tls: Option<TlsFacts>,
  request: &Request<Bytes>,
) -> Result<Response<Bytes>, No> {
  let question = question_in(request)?;
  let answer = dns::answer(house, name, between, tls, &question).await;
  let answer = answer.ok_or((StatusCode::BAD_REQUEST, "this is no DNS question"))?;
  let seconds = limentin_dns::lifetime(&answer).unwrap_or(0);
  let mut response = Response::new(Bytes::from(answer));
  let headers = response.headers_mut();
  headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(MESSAGE));
  if let Ok(value) = HeaderValue::try_from(format!("max-age={seconds}")) {
    headers.insert(header::CACHE_CONTROL, value);
  }
  Ok(response)
}

fn question_in(request: &Request<Bytes>) -> Result<Bytes, No> {
  let too_long = (StatusCode::PAYLOAD_TOO_LARGE, "the question is too long");
  if request.method() == Method::POST {
    let kind = request.headers().get(header::CONTENT_TYPE);
    if kind.is_none_or(|kind| kind != MESSAGE) {
      let text = "the body has to be application/dns-message";
      return Err((StatusCode::UNSUPPORTED_MEDIA_TYPE, text));
    }
    let body = request.body();
    return match body.len() > LARGEST_QUESTION {
      true => Err(too_long),
      false => Ok(body.clone()),
    };
  }
  if !matches!(*request.method(), Method::GET | Method::HEAD) {
    let text = "only GET and POST can ask a question";
    return Err((StatusCode::METHOD_NOT_ALLOWED, text));
  }
  let mut values = request.uri().query().unwrap_or_default().split('&');
  let text = values.find_map(|pair| pair.strip_prefix("dns="));
  let text = text.ok_or((StatusCode::BAD_REQUEST, "there is no question in ?dns="))?;
  if text.len() > LARGEST_QUESTION * 4 / 3 {
    return Err(too_long);
  }
  // Some clients fill it up, although they shouldn't.
  let text = text.trim_end_matches('=').trim_end_matches("%3D");
  let question = BASE64_URL_SAFE_NO_PAD.decode(text);
  let question = question.map_err(|_| (StatusCode::BAD_REQUEST, "?dns= isn't base64url"))?;
  Ok(question.into())
}

#[cfg(test)]
mod tests {
  use super::*;

  fn asked(method: &str, uri: &str, kind: Option<&str>, body: &[u8]) -> Result<Bytes, u16> {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(kind) = kind {
      request = request.header("content-type", kind);
    }
    let request = request.body(Bytes::copy_from_slice(body));
    question_in(&request.expect("a request")).map_err(|(status, _)| status.as_u16())
  }

  #[test]
  fn a_question_comes_in_the_address_or_in_the_body() {
    // The example of RFC 8484.
    let text = "AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB";
    let question = asked("GET", &format!("/dns-query?dns={text}"), None, b"");
    let question = question.expect("a question");
    assert!(question.ends_with(b"\x03www\x07example\x03com\x00\x00\x01\x00\x01"));
    let filled = asked("GET", "/dns-query?a=b&dns=AAA=", None, b"");
    assert_eq!(filled.as_deref(), Ok(b"\0\0".as_slice()));
    let post = asked("POST", "/dns-query", Some(MESSAGE), &question);
    assert_eq!(post, Ok(question));
  }

  #[test]
  fn anything_else_is_refused() {
    let long = "A".repeat(LARGEST_QUESTION * 2);
    for (method, uri, kind, body, status) in [
      ("GET", "/dns-query", None, "", 400),
      ("GET", "/dns-query?dns=a+b/", None, "", 400),
      ("GET", &format!("/dns-query?dns={long}"), None, "", 413),
      ("POST", "/dns-query", None, "x", 415),
      ("POST", "/dns-query", Some("application/json"), "{}", 415),
      ("POST", "/dns-query", Some(MESSAGE), &long, 413),
      ("PUT", "/dns-query", Some(MESSAGE), "x", 405),
    ] {
      let came = asked(method, uri, kind, body.as_bytes());
      assert_eq!(came, Err(status), "{method} {status}");
    }
  }
}
