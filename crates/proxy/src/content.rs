use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use http_body::Body as _;
use limentin_config::{Coding, Compression};
use limentin_http::{Body, choose_coding, pack, unpack};

use crate::facts::Known;
use crate::reply::{Failure, Reply};

/// The same for everybody, so there is no secret in them that their length could give away.
const PUBLIC_TYPES: [&str; 6] = [
  "application/javascript",
  "application/manifest+json",
  "application/wasm",
  "image/svg+xml",
  "text/css",
  "text/javascript",
];

/// Packs an answer for a client that wants it, or unpacks one for a client that can't.
pub fn fit_to_client(
  known: &Known,
  compression: &Compression,
  mut reply: Reply,
) -> Result<Reply, Failure> {
  let headers = reply.response.headers();
  let is_whole = !matches!(
    reply.response.status(),
    StatusCode::NO_CONTENT | StatusCode::PARTIAL_CONTENT | StatusCode::NOT_MODIFIED
  );
  if !is_whole || known.method == Method::HEAD || has(headers, "cache-control", "no-transform") {
    return Ok(reply);
  }
  let change: fn(Body, Coding) -> std::io::Result<Body>;
  let coding = match headers.get(header::CONTENT_ENCODING) {
    Some(packed) => {
      let packed = packed.to_str().ok().and_then(Coding::parse);
      let Some(packed) = packed.filter(|_| compression.unpack) else {
        return Ok(reply);
      };
      change = unpack;
      let is_understood = choose_coding(&known.headers, &[packed]).is_some();
      (!is_understood).then_some(packed)
    }
    None => {
      let length = reply.response.body().size_hint().upper();
      let is_short = length.is_some_and(|length| length < compression.min_bytes);
      if is_short || !is_packable(known, compression, headers) {
        return Ok(reply);
      }
      change = pack;
      choose_coding(&known.headers, &compression.codings)
    }
  };
  let headers = reply.response.headers_mut();
  if !has(headers, "vary", "accept-encoding") && !has(headers, "vary", "*") {
    headers.append(header::VARY, HeaderValue::from_static("Accept-Encoding"));
  }
  let Some(coding) = coding else {
    return Ok(reply);
  };
  if headers.remove(header::CONTENT_ENCODING).is_none() {
    let name = HeaderValue::from_static(coding.name());
    headers.insert(header::CONTENT_ENCODING, name);
  }
  headers.remove(header::CONTENT_LENGTH);
  headers.remove(header::ACCEPT_RANGES);
  headers.remove("content-md5");
  headers.remove("content-digest");
  // It no longer is the same byte for byte.
  if let Some(tag) = headers.get(header::ETAG).and_then(|tag| tag.to_str().ok())
    && !tag.starts_with("W/")
    && let Ok(tag) = HeaderValue::from_str(&format!("W/{tag}"))
  {
    headers.insert(header::ETAG, tag);
  }
  let (parts, body) = reply.response.into_parts();
  let body = change(body, coding).map_err(|_| {
    let text = "no memory to pack the answer";
    Failure::new(StatusCode::INTERNAL_SERVER_ERROR, text)
  })?;
  reply.response = http::Response::from_parts(parts, body);
  Ok(reply)
}

fn is_packable(known: &Known, compression: &Compression, headers: &HeaderMap) -> bool {
  let kind = headers.get(header::CONTENT_TYPE);
  let Some(kind) = kind.and_then(|kind| kind.to_str().ok()) else {
    return false;
  };
  let kind = kind.split(';').next().unwrap_or_default().trim();
  let is = |other: &str| other.eq_ignore_ascii_case(kind);
  if !compression.types.iter().any(|other| is(other)) {
    return false;
  }
  let is_private = [header::AUTHORIZATION, header::COOKIE]
    .iter()
    .any(|name| known.headers.contains_key(name))
    || headers.contains_key(header::SET_COOKIE);
  // Without TLS there is nothing left to protect.
  let can_leak = known.scheme == "https" && is_private;
  compression.private || !can_leak || PUBLIC_TYPES.iter().any(|other| is(other))
}

/// Whether a header with a list has this entry.
fn has(headers: &HeaderMap, name: &str, wanted: &str) -> bool {
  headers
    .get_all(name)
    .iter()
    .filter_map(|value| value.to_str().ok())
    .flat_map(|value| value.split(','))
    .any(|entry| entry.trim().eq_ignore_ascii_case(wanted))
}
