//! The head of a request, once we know that it follows the rules.

use bytes::Bytes;
use http::uri::{Authority, PathAndQuery, Scheme};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri, Version};

use crate::fields::Fields;

/// A request that breaks the rules of HTTP/2 or HTTP/3 (RFC 9113, section 8, and RFC 9114,
/// section 4).
#[derive(Debug, Eq, PartialEq)]
pub struct Malformed;

/// In the extensions of a request that starts a WebSocket (RFC 8441 and RFC 9220). Its
/// frames are in the bodies.
#[derive(Clone, Copy, Debug)]
pub struct WantsWebSocket;

pub struct Head {
  pub method: Method,
  /// `host:port`. Empty if the client didn't say it.
  pub authority: String,
  pub scheme: String,
  /// Path and query as they came.
  pub path: String,
  /// It wants to open a WebSocket.
  pub is_websocket: bool,
  /// Of the body, if the client said it.
  pub length: Option<u64>,
  /// All that isn't above. Several `Cookie` headers are one here, and it is the last.
  pub fields: Fields,
}

/// Letters of a name. Capital ones aren't allowed here.
fn is_name(name: &[u8]) -> bool {
  let is_good = |byte: &u8| {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_.!#$%&'*+^`|~".contains(byte)
  };
  !name.is_empty() && name.iter().all(is_good)
}

fn is_value(value: &[u8]) -> bool {
  let is_good = |byte: &u8| *byte >= 0x20 && *byte != 0x7f || *byte == b'\t';
  let is_space = |byte: Option<&u8>| matches!(byte, Some(b' ' | b'\t'));
  value.iter().all(is_good) && !is_space(value.first()) && !is_space(value.last())
}

/// What belongs to one connection of HTTP/1.
pub fn is_for_http1(name: &[u8]) -> bool {
  matches!(
    name,
    b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"upgrade"
  )
}

pub fn read_length(value: &[u8]) -> Result<u64, Malformed> {
  let is_number = !value.is_empty() && value.iter().all(u8::is_ascii_digit);
  let text = std::str::from_utf8(value).ok().filter(|_| is_number);
  text.and_then(|text| text.parse().ok()).ok_or(Malformed)
}

/// What comes before the headers.
#[derive(Default)]
struct First {
  method: Option<Method>,
  authority: Option<String>,
  scheme: Option<String>,
  path: Option<String>,
  protocol: Option<String>,
}

impl First {
  fn take(&mut self, name: &[u8], value: &[u8]) -> Result<(), Malformed> {
    if name == b":method" {
      let method = Method::from_bytes(value).map_err(|_| Malformed)?;
      return match self.method.replace(method) {
        None => Ok(()),
        Some(_) => Err(Malformed),
      };
    }
    let place = match name {
      b":authority" => &mut self.authority,
      b":scheme" => &mut self.scheme,
      b":path" => &mut self.path,
      b":protocol" => &mut self.protocol,
      _ => return Err(Malformed),
    };
    let text = std::str::from_utf8(value).map_err(|_| Malformed)?;
    match place.replace(text.to_owned()) {
      None => Ok(()),
      Some(_) => Err(Malformed),
    }
  }
}

impl Head {
  /// # Errors
  /// When it breaks the rules.
  pub fn read(sent: &Fields) -> Result<Self, Malformed> {
    let mut first = First::default();
    let mut fields = Fields::new(usize::MAX);
    let (mut length, mut cookies, mut host) = (None, Vec::new(), None);
    for (name, value) in sent.iter() {
      if !is_value(value) {
        return Err(Malformed);
      }
      if name.first() == Some(&b':') {
        // They come before everything else.
        if !fields.is_empty() || !cookies.is_empty() || host.is_some() {
          return Err(Malformed);
        }
        first.take(name, value)?;
        continue;
      }
      if !is_name(name) || is_for_http1(name) {
        return Err(Malformed);
      }
      match name {
        b"te" if value != b"trailers" => return Err(Malformed),
        b"content-length" => {
          let new = read_length(value)?;
          if length.replace(new).is_some_and(|length| length != new) {
            return Err(Malformed);
          }
        }
        // Clients cut it into pieces, because each of them is short when it comes again.
        b"cookie" => {
          if !cookies.is_empty() {
            cookies.extend_from_slice(b"; ");
          }
          cookies.extend_from_slice(value);
          continue;
        }
        b"host" => {
          let new = String::from_utf8(value.to_vec()).map_err(|_| Malformed)?;
          if host.replace(new).is_some() {
            return Err(Malformed);
          }
          continue;
        }
        _ => {}
      }
      fields.add(name, value);
    }
    if !cookies.is_empty() {
      fields.add(b"cookie", &cookies);
    }
    let authority = match (first.authority, host) {
      (Some(authority), Some(host)) if !authority.eq_ignore_ascii_case(&host) => {
        return Err(Malformed);
      }
      (Some(authority), _) => authority,
      (None, host) => host.unwrap_or_default(),
    };
    let method = first.method.ok_or(Malformed)?;
    let is_websocket = match first.protocol {
      // Nobody was told that they may use other protocols.
      Some(protocol) if method != Method::CONNECT || protocol != "websocket" => {
        return Err(Malformed);
      }
      other => other.is_some(),
    };
    let (scheme, path) = if method == Method::CONNECT && !is_websocket {
      if first.scheme.is_some() || first.path.is_some() || authority.is_empty() {
        return Err(Malformed);
      }
      (String::new(), String::new())
    } else {
      let path = first
        .path
        .filter(|path| !path.is_empty())
        .ok_or(Malformed)?;
      if !path.starts_with('/') && !(path == "*" && method == Method::OPTIONS) {
        return Err(Malformed);
      }
      (first.scheme.ok_or(Malformed)?, path)
    };
    Ok(Self {
      method,
      authority,
      scheme,
      path,
      is_websocket,
      length,
      fields,
    })
  }

  /// Whether the client waits for a word before it sends the body.
  #[must_use]
  pub fn expects_go_ahead(&self) -> bool {
    let mut fields = self.fields.iter();
    fields.any(|(name, value)| name == b"expect" && value.eq_ignore_ascii_case(b"100-continue"))
  }

  /// In the way that most libraries have it.
  ///
  /// # Errors
  /// When they don't take it.
  pub fn into_request<B>(self, version: Version, body: B) -> Result<http::Request<B>, Malformed> {
    let mut parts = http::uri::Parts::default();
    if !self.authority.is_empty() {
      let authority = Authority::from_maybe_shared(Bytes::from(self.authority));
      parts.authority = Some(authority.map_err(|_| Malformed)?);
    }
    if !self.path.is_empty() {
      let path = PathAndQuery::from_maybe_shared(Bytes::from(self.path));
      parts.path_and_query = Some(path.map_err(|_| Malformed)?);
      if parts.authority.is_some() {
        parts.scheme = Some(Scheme::try_from(self.scheme.as_str()).map_err(|_| Malformed)?);
      }
    }
    let mut request = http::Request::new(body);
    *request.uri_mut() = Uri::from_parts(parts).map_err(|_| Malformed)?;
    *request.method_mut() = self.method;
    *request.version_mut() = version;
    *request.headers_mut() = collect(&self.fields)?;
    if self.is_websocket {
      request.extensions_mut().insert(WantsWebSocket);
    }
    Ok(request)
  }
}

fn collect(fields: &Fields) -> Result<HeaderMap, Malformed> {
  let mut headers = HeaderMap::with_capacity(fields.len());
  for (name, value) in fields.iter() {
    let name = HeaderName::from_bytes(name).map_err(|_| Malformed)?;
    let value = HeaderValue::from_bytes(value).map_err(|_| Malformed)?;
    headers.append(name, value);
  }
  Ok(headers)
}

/// Whether a header is useless or dangerous after a body, as RFC 9110 6.5.1 has it: it says how to
/// read the message, where it goes, who sent it or what to do with it. By then the rules have
/// decided, and a server that adds it to the others would see something that nobody checked.
#[must_use]
pub fn belongs_before_body(name: &[u8]) -> bool {
  let is_plain = matches!(
    name,
    b"host"
      | b"te"
      | b"trailer"
      | b"expect"
      | b"range"
      | b"max-forwards"
      | b"cache-control"
      | b"pragma"
      | b"authorization"
      | b"proxy-authorization"
      | b"cookie"
      | b"set-cookie"
      | b"origin"
      | b"forwarded"
      | b"x-real-ip"
      | b"x-request-id"
  );
  let starts = [&b"content-"[..], b"if-", b"x-forwarded-"];
  is_plain || is_for_http1(name) || starts.iter().any(|start| name.starts_with(start))
}

/// Takes away what may not come after a body.
pub fn clean_trailers(trailers: &mut HeaderMap) {
  let names: Vec<_> = trailers.keys().cloned().collect();
  for name in names {
    if belongs_before_body(name.as_str().as_bytes()) {
      trailers.remove(name);
    }
  }
}

/// What may come after the body of a request.
///
/// # Errors
/// When it may not.
pub fn trailers(fields: &Fields) -> Result<HeaderMap, Malformed> {
  let is_good =
    |(name, value): (&[u8], &[u8])| is_name(name) && !belongs_before_body(name) && is_value(value);
  if !fields.iter().all(is_good) {
    return Err(Malformed);
  }
  collect(fields)
}

#[cfg(test)]
mod tests {
  use super::*;

  const GET: [(&str, &str); 4] = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/a?b=c"),
  ];

  fn read(first: &[(&str, &str)], rest: &[(&str, &str)]) -> Result<Head, Malformed> {
    let mut fields = Fields::new(10_000);
    for (name, value) in first.iter().chain(rest) {
      fields.add(name.as_bytes(), value.as_bytes());
    }
    Head::read(&fields)
  }

  fn is_refused(first: &[(&str, &str)], rest: &[(&str, &str)]) -> bool {
    read(first, rest).is_err()
  }

  #[test]
  fn reads_an_ordinary_request() {
    let head = read(&GET, &[("accept", "*/*"), ("content-length", "3")]).expect("a head");
    assert_eq!(head.length, Some(3));
    let request = head.into_request(Version::HTTP_2, ()).expect("a request");
    assert_eq!(request.uri(), "https://example.com/a?b=c");
    assert_eq!(request.version(), Version::HTTP_2);
    assert_eq!(request.headers().get("accept").expect("one"), "*/*");
  }

  #[test]
  fn puts_the_pieces_of_a_cookie_together() {
    let head = read(&GET, &[("cookie", "a=1"), ("x", "y"), ("cookie", "b=2")]).expect("a head");
    let all: Vec<_> = head.fields.iter().collect();
    assert_eq!(all, [(&b"x"[..], &b"y"[..]), (b"cookie", b"a=1; b=2")]);
  }

  #[test]
  fn the_two_ways_to_name_the_host_have_to_agree() {
    let without = [(":method", "GET"), (":scheme", "https"), (":path", "/")];
    let head = read(&without, &[("host", "example.com")]).expect("a head");
    assert_eq!(head.authority, "example.com");
    assert!(read(&GET, &[("host", "Example.com")]).is_ok());
    assert!(is_refused(&GET, &[("host", "other.com")]));
    assert!(is_refused(&without, &[("host", "a"), ("host", "a")]));
  }

  #[test]
  fn refuses_what_the_standard_forbids() {
    for (name, value) in [
      ("Accept", "a"),
      ("", "a"),
      ("a b", "a"),
      ("a:b", "a"),
      ("connection", "close"),
      ("transfer-encoding", "chunked"),
      ("upgrade", "h2c"),
      ("te", "gzip"),
      (":path", "/"),
      (":status", "200"),
      ("x", "a\r\nb: c"),
      ("x", "a\0"),
      ("x", " a"),
      ("x", "a "),
      ("content-length", "+3"),
      ("content-length", ""),
      ("content-length", "99999999999999999999999"),
    ] {
      assert!(is_refused(&GET, &[(name, value)]), "{name}: {value:?}");
    }
    assert!(is_refused(
      &GET,
      &[("content-length", "3"), ("content-length", "4")]
    ));
    // A header before the first ones.
    assert!(is_refused(&[("x", "y")], &GET));
    assert!(!is_refused(
      &GET,
      &[("x", "y"), ("te", "trailers"), ("x-a_b", "a\tb c")]
    ));
  }

  #[test]
  fn needs_all_of_the_first_ones() {
    for left in [0, 1, 3] {
      let mut some = GET.to_vec();
      some.remove(left);
      assert!(is_refused(&some, &[]), "without {left}");
    }
    for path in ["", "a", "*", "http://a/"] {
      let first = [(":method", "GET"), (":scheme", "https"), (":path", path)];
      assert!(is_refused(&first, &[]), "{path}");
    }
    let options = [(":method", "OPTIONS"), (":scheme", "https"), (":path", "*")];
    assert!(!is_refused(&options, &[]));
  }

  #[test]
  fn knows_the_ways_to_connect() {
    let tunnel = [(":method", "CONNECT"), (":authority", "a:443")];
    assert!(!read(&tunnel, &[]).expect("a head").is_websocket);
    assert!(is_refused(&[(":method", "CONNECT")], &[]));
    assert!(is_refused(&[tunnel[0], tunnel[1], (":path", "/")], &[]));
    let mut websocket = GET.to_vec();
    websocket.push((":protocol", "websocket"));
    assert!(is_refused(&websocket, &[]), "with GET");
    if let Some(first) = websocket.first_mut() {
      first.1 = "CONNECT";
    }
    assert!(read(&websocket, &[]).expect("a head").is_websocket);
    if let Some(last) = websocket.last_mut() {
      last.1 = "other";
    }
    assert!(is_refused(&websocket, &[]));
  }

  #[test]
  fn trailers_have_no_first_ones() {
    let mut fields = Fields::new(1000);
    fields.add(b"grpc-status", b"0");
    assert_eq!(trailers(&fields).expect("some").len(), 1);
    fields.add(b":path", b"/");
    assert_eq!(trailers(&fields), Err(Malformed));
  }

  #[test]
  fn trailers_change_nothing_that_was_checked() {
    let is_good = |name: &str| {
      let mut fields = Fields::new(1000);
      fields.add(name.as_bytes(), b"1");
      let mut map = HeaderMap::new();
      let name = HeaderName::from_bytes(name.as_bytes()).expect("a name");
      map.insert(name, HeaderValue::from_static("1"));
      clean_trailers(&mut map);
      assert_eq!(map.len(), usize::from(trailers(&fields).is_ok()));
      trailers(&fields).is_ok()
    };
    for name in [
      "grpc-status",
      "grpc-message",
      "digest",
      "x-checksum",
      "etag",
    ] {
      assert!(is_good(name), "{name}");
    }
    for name in [
      "host",
      "content-length",
      "content-type",
      "transfer-encoding",
      "authorization",
      "cookie",
      "if-match",
      "x-forwarded-for",
      "forwarded",
    ] {
      assert!(!is_good(name), "{name}");
    }
  }
}
