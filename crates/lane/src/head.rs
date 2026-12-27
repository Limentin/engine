//! Heads of HTTP/1 messages, read where they lie. Nothing is copied, and nothing is guessed: a
//! request that is unusual in any way goes the long way, where `hyper` reads it.

use std::mem::MaybeUninit;

use http::Method;
use httparse::{Header, ParserConfig, Status};

/// More headers than this are unusual.
pub const MOST_HEADERS: usize = 64;
/// An answer can't go the long way any more, so it may have as many as there.
pub const MOST_ANSWER_HEADERS: usize = 100;
/// The largest head, in bytes.
pub const LARGEST_HEAD: usize = 64 * 1024;

pub type Headers<'b, const MOST: usize = MOST_HEADERS> = [MaybeUninit<Header<'b>>; MOST];

/// Room for the headers of one message.
pub fn room<'b, const MOST: usize>() -> Headers<'b, MOST> {
  [const { MaybeUninit::uninit() }; MOST]
}

/// Which headers stay behind, one bit for each.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Left(u128);

impl Left {
  pub fn leave(&mut self, number: usize) {
    self.0 |= 1 << (number % 128);
  }

  pub fn has(self, number: usize) -> bool {
    self.0 & (1 << (number % 128)) != 0
  }
}

/// The head of a request.
#[derive(Debug)]
pub struct Request<'h, 'b> {
  pub method: Method,
  /// Path and query as they came.
  pub target: &'b str,
  pub path: &'b str,
  pub query: Option<&'b str>,
  /// The value of `Host`.
  pub host: &'b str,
  /// Of the body.
  pub length: u64,
  /// The client said how long the body is.
  pub has_length: bool,
  /// The client wants no other answer on this connection.
  pub is_last: bool,
  /// What ends at the gateway.
  pub left: Left,
  /// Whether there is something that only a trusted proxy may say.
  pub has_claims: bool,
  pub headers: &'h [Header<'b>],
  /// How long the head is, in bytes.
  pub size: usize,
  /// What the client sent, with the headers in it. Nothing if they came in another way.
  pub bytes: &'b [u8],
}

pub enum Read<T> {
  /// The rest isn't there yet.
  More,
  Whole(T),
  /// Not for this lane.
  Unusual,
}

fn is(name: &str, other: &str) -> bool {
  name.eq_ignore_ascii_case(other)
}

/// The number in `Content-Length`, if there is nothing else in it.
fn read_length(value: &[u8]) -> Option<u64> {
  let is_number = !value.is_empty() && value.len() < 19 && value.iter().all(u8::is_ascii_digit);
  let text = std::str::from_utf8(value).ok().filter(|_| is_number)?;
  text.parse().ok()
}

/// Letters that every server reads in the same way in an address.
fn is_plain(byte: u8) -> bool {
  byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/%".contains(&byte)
}

/// Reads the head of a request. `headers` gets the headers.
pub fn read_request<'h, 'b>(
  bytes: &'b [u8],
  headers: &'h mut Headers<'b>,
) -> Read<Request<'h, 'b>> {
  let mut parsed = httparse::Request::new(&mut []);
  let size = match parsed.parse_with_uninit_headers(bytes, headers) {
    Ok(Status::Complete(size)) => size,
    Ok(Status::Partial) => return Read::More,
    Err(_) => return Read::Unusual,
  };
  let (Some(method), Some(target), Some(1)) = (parsed.method, parsed.path, parsed.version) else {
    return Read::Unusual;
  };
  let Ok(method) = Method::from_bytes(method.as_bytes()) else {
    return Read::Unusual;
  };
  match look(method, target, parsed.headers, bytes, size) {
    Some(request) => Read::Whole(request),
    None => Read::Unusual,
  }
}

/// The same for a head of HTTP/2 or HTTP/3, which was taken apart before.
pub fn take_apart<'h, 'b>(
  head: &'b limentin_message::Head,
  headers: &'h mut [Header<'b>; MOST_HEADERS],
) -> Option<Request<'h, 'b>> {
  let count = 1 + head.fields.len();
  let used = headers.get_mut(..count)?;
  let host = ("host".as_bytes(), head.authority.as_bytes());
  for (header, (name, value)) in used
    .iter_mut()
    .zip(std::iter::once(host).chain(head.fields.iter()))
  {
    *header = Header {
      name: std::str::from_utf8(name).ok()?,
      value,
    };
  }
  look(head.method.clone(), &head.path, used, &[], 0)
}

/// Finds out what the headers mean. `None`: something else than usual.
fn look<'h, 'b>(
  method: Method,
  target: &'b str,
  headers: &'h [Header<'b>],
  bytes: &'b [u8],
  size: usize,
) -> Option<Request<'h, 'b>> {
  let is_http2 = bytes.is_empty();
  let (path, query) = match target.split_once('?') {
    Some((path, query)) => (path, Some(query)),
    None => (target, None),
  };
  let is_good = path.starts_with('/')
    && path.bytes().all(is_plain)
    && query.is_none_or(|query| {
      query
        .bytes()
        .all(|byte| is_plain(byte) || b"?[]|".contains(&byte))
    });
  if !is_good || method == Method::CONNECT {
    return None;
  }
  let mut request = Request {
    method,
    target,
    path,
    query,
    host: "",
    length: 0,
    has_length: false,
    is_last: false,
    headers,
    left: Left::default(),
    has_claims: false,
    size,
    bytes,
  };
  let mut has_cookie = false;
  for (number, header) in request.headers.iter().enumerate() {
    let (name, value) = (header.name, header.value);
    // Many backends can't tell `X_User` from `X-User`.
    if name.contains('_') {
      return None;
    }
    match name.len() {
      // Browsers say it with every request of HTTP/2, and it only counts up to here.
      2 if is(name, "te") && is_http2 => request.left.leave(number),
      2 if is(name, "te") => return None,
      4 if is(name, "host") => match std::str::from_utf8(value) {
        Ok(host) if request.host.is_empty() && !host.is_empty() => request.host = host,
        _ => return None,
      },
      6 if is(name, "expect") => return None,
      6 if is(name, "cookie") => {
        if std::mem::replace(&mut has_cookie, true) {
          return None;
        }
      }
      7 if is(name, "upgrade") || is(name, "trailer") => return None,
      9 if is(name, "forwarded") => request.left.leave(number),
      10 if is(name, "connection") => {
        if value.eq_ignore_ascii_case(b"close") {
          request.is_last = true;
        } else if !value.eq_ignore_ascii_case(b"keep-alive") {
          return None;
        }
        request.left.leave(number);
      }
      10 if is(name, "keep-alive") => request.left.leave(number),
      11 if is(name, "client-cert") => request.has_claims = true,
      12 if is(name, "content-type") => {
        let start = value.get(..16);
        if start.is_some_and(|start| start.eq_ignore_ascii_case(b"application/grpc")) {
          return None;
        }
      }
      14 if is(name, "content-length") => match read_length(value) {
        Some(length) if !std::mem::replace(&mut request.has_length, true) => {
          request.length = length
        }
        _ => return None,
      },
      14 if is(name, "http2-settings") => request.left.leave(number),
      15 if is(name, "x-forwarded-for") => request.has_claims = true,
      16 if is(name, "x-forwarded-host") => request.has_claims = true,
      17 if is(name, "x-forwarded-proto") || is(name, "client-cert-chain") => {
        request.has_claims = true;
      }
      16 if is(name, "proxy-connection") => request.left.leave(number),
      17 if is(name, "transfer-encoding") => return None,
      18 if is(name, "proxy-authenticate") => request.left.leave(number),
      19 if is(name, "proxy-authorization") => request.left.leave(number),
      _ => {}
    }
  }
  if request.host.is_empty() {
    return None;
  }
  Some(request)
}

/// How the body of an answer ends.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ends {
  /// There is none.
  AtOnce,
  After(u64),
  Chunked,
  WithTheConnection,
}

/// The head of an answer.
#[derive(Debug)]
pub struct Answer<'h, 'b> {
  pub status: u16,
  pub ends: Ends,
  /// The server closes the connection after it.
  pub is_last: bool,
  pub has_date: bool,
  pub left: Left,
  pub headers: &'h [Header<'b>],
  /// How long the head is, in bytes.
  pub size: usize,
}

/// Reads the head of an answer to a request with this method. `Err`: nobody can say what it means.
pub fn read_answer<'h, 'b>(
  bytes: &'b [u8],
  headers: &'h mut Headers<'b, MOST_ANSWER_HEADERS>,
  method: &Method,
) -> Result<Option<Answer<'h, 'b>>, &'static str> {
  let mut parsed = httparse::Response::new(&mut []);
  let config = ParserConfig::default();
  let size = match config.parse_response_with_uninit_headers(&mut parsed, bytes, headers) {
    Ok(Status::Complete(size)) => size,
    Ok(Status::Partial) => return Ok(None),
    Err(_) => return Err("its answer is not HTTP/1"),
  };
  let (Some(status), Some(version)) = (parsed.code, parsed.version) else {
    return Err("its answer is not HTTP/1");
  };
  let mut answer = Answer {
    status,
    ends: Ends::WithTheConnection,
    is_last: version == 0,
    has_date: false,
    left: Left::default(),
    headers: parsed.headers,
    size,
  };
  let (mut length, mut chunked, mut names) = (None, false, false);
  let mut lengths = Left::default();
  for (number, header) in answer.headers.iter().enumerate() {
    let (name, value) = (header.name, header.value);
    match name.len() {
      4 if is(name, "date") => answer.has_date = true,
      2 if is(name, "te") => answer.left.leave(number),
      7 if is(name, "trailer") || is(name, "upgrade") => answer.left.leave(number),
      10 if is(name, "keep-alive") => answer.left.leave(number),
      10 if is(name, "connection") => {
        answer.left.leave(number);
        if value.eq_ignore_ascii_case(b"keep-alive") {
          answer.is_last = false;
        } else if value.eq_ignore_ascii_case(b"close") {
          answer.is_last = true;
        } else {
          names = true;
        }
      }
      14 if is(name, "content-length") => {
        let new = read_length(value).ok_or("the length of its answer is no number")?;
        if length.is_some_and(|length| length != new) {
          return Err("its answer has two lengths");
        }
        // Twice the same is one too many for a client.
        if length.is_some() {
          answer.left.leave(number);
        }
        length = Some(new);
        lengths.leave(number);
      }
      16 if is(name, "proxy-connection") => answer.left.leave(number),
      17 if is(name, "transfer-encoding") => {
        if chunked || !value.eq_ignore_ascii_case(b"chunked") {
          return Err("its answer is packed in an unknown way");
        }
        chunked = true;
        answer.left.leave(number);
      }
      18 if is(name, "proxy-authenticate") => answer.left.leave(number),
      19 if is(name, "proxy-authorization") => answer.left.leave(number),
      _ => {}
    }
  }
  if names {
    leave_named(answer.headers, &mut answer);
  }
  let has_no_body = *method == Method::HEAD || matches!(status, 100..=199 | 204 | 304);
  answer.ends = match (has_no_body, chunked, length) {
    (true, ..) => Ends::AtOnce,
    (_, true, _) => Ends::Chunked,
    (_, _, Some(length)) => Ends::After(length),
    _ => Ends::WithTheConnection,
  };
  if chunked || status == 204 {
    answer.left.0 |= lengths.0;
  }
  Ok(Some(answer))
}

/// `Connection` can name other headers that end at the gateway.
fn leave_named(headers: &[Header<'_>], answer: &mut Answer<'_, '_>) {
  let lists = headers
    .iter()
    .filter(|header| is(header.name, "connection"));
  let named = lists.flat_map(|header| header.value.split(|byte| *byte == b','));
  for named in named.map(<[u8]>::trim_ascii) {
    if named.eq_ignore_ascii_case(b"close") {
      answer.is_last = true;
      continue;
    }
    if named.eq_ignore_ascii_case(b"content-length") {
      continue;
    }
    for (number, header) in headers.iter().enumerate() {
      if header.name.as_bytes().eq_ignore_ascii_case(named) {
        answer.left.leave(number);
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn is_usual(text: &str) -> bool {
    let mut headers = room();
    matches!(read_request(text.as_bytes(), &mut headers), Read::Whole(_))
  }

  #[test]
  fn reads_an_ordinary_request() {
    let text = "POST /a/b?c=d&e HTTP/1.1\r\nHost: x.com:81\r\nConnection: keep-alive\r\n\
                X-Forwarded-For: 1.1.1.1\r\nContent-Length: 12\r\n\r\nhello";
    let mut headers = room();
    let Read::Whole(request) = read_request(text.as_bytes(), &mut headers) else {
      panic!("not read");
    };
    assert_eq!((request.path, request.query), ("/a/b", Some("c=d&e")));
    assert_eq!((request.host, request.length), ("x.com:81", 12));
    assert_eq!(request.size, text.len() - 5);
    assert!(request.left.has(1) && !request.left.has(0) && !request.is_last);
    assert!(request.has_claims);
  }

  #[test]
  fn every_cut_of_a_head_waits_for_the_rest() {
    let text = "GET / HTTP/1.1\r\nHost: a\r\nCookie: b=c\r\n\r\n";
    for end in 0..text.len() {
      let mut headers = room();
      let read = read_request(&text.as_bytes()[..end], &mut headers);
      assert!(matches!(read, Read::More), "{end}");
    }
  }

  #[test]
  fn whatever_is_unusual_goes_the_long_way() {
    let with = |line: &str| format!("GET / HTTP/1.1\r\nHost: a\r\n{line}\r\n\r\n");
    assert!(is_usual(&with("Accept: */*")));
    assert!(is_usual(&with("Connection: close")));
    for line in [
      "Host: b",
      "Transfer-Encoding: chunked",
      "Content-Length: 1\r\nContent-Length: 1",
      "Content-Length: +1",
      "Content-Length: 1, 1",
      "Content-Length:",
      "Content-Length: 99999999999999999999",
      "Connection: upgrade",
      "Connection: keep-alive, x-user",
      "Upgrade: websocket",
      "Expect: 100-continue",
      "TE: trailers",
      "Trailer: x",
      "Cookie: a=1\r\nCookie: b=2",
      "X_Forwarded_For: 1.1.1.1",
      "Content-Type: application/grpc+proto",
      "Accept : x",
      "Accept: x\r\n folded",
    ] {
      assert!(!is_usual(&with(line)), "{line}");
    }
    for text in [
      "GET / HTTP/1.0\r\nHost: a\r\n\r\n",
      "GET / HTTP/1.1\r\n\r\n",
      "GET / HTTP/1.1\r\nHost:\r\n\r\n",
      "GET http://a/ HTTP/1.1\r\nHost: a\r\n\r\n",
      "CONNECT a:1 HTTP/1.1\r\nHost: a\r\n\r\n",
      "OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n",
      "GET /a#b HTTP/1.1\r\nHost: a\r\n\r\n",
      "GET /\\a HTTP/1.1\r\nHost: a\r\n\r\n",
      "GET /\u{e9} HTTP/1.1\r\nHost: a\r\n\r\n",
      "GET /?a=\"b\" HTTP/1.1\r\nHost: a\r\n\r\n",
      "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
      "\u{16}\u{3}\u{1}",
    ] {
      assert!(!is_usual(text), "{text}");
    }
    let many = (0..=MOST_HEADERS).fold(String::new(), |all, number| {
      all + &format!("a{number}: b\r\n")
    });
    assert!(!is_usual(&with(many.trim_end())));
  }

  /// How it ends, whether it is the last one, and which headers stay behind.
  type Seen = (Ends, bool, Left);

  fn answer(text: &str, method: &Method) -> Result<Option<Seen>, &'static str> {
    let mut headers = room();
    let answer = read_answer(text.as_bytes(), &mut headers, method)?;
    Ok(answer.map(|answer| (answer.ends, answer.is_last, answer.left)))
  }

  #[test]
  fn knows_how_an_answer_ends() {
    let read = |head: &str, method| {
      let answer = answer(&format!("HTTP/1.1 {head}\r\n\r\n"), &method);
      let answer = answer.expect("an answer").expect("all of it");
      (answer.0, answer.1)
    };
    for (head, wanted) in [
      ("200 OK\r\nContent-Length: 5", Ends::After(5)),
      (
        "200 OK\r\nContent-Length: 5\r\nContent-Length: 5",
        Ends::After(5),
      ),
      ("200 OK\r\nTransfer-Encoding: Chunked", Ends::Chunked),
      (
        "200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5",
        Ends::Chunked,
      ),
      ("200 OK", Ends::WithTheConnection),
      ("204 No Content\r\nContent-Length: 5", Ends::AtOnce),
      ("304 Not Modified\r\nContent-Length: 5", Ends::AtOnce),
    ] {
      assert_eq!(read(head, Method::GET), (wanted, false), "{head}");
    }
    assert_eq!(
      read("200 OK\r\nContent-Length: 5", Method::HEAD).0,
      Ends::AtOnce
    );
    assert!(read("200 OK\r\nConnection: x, Close", Method::GET).1);
    let old = answer("HTTP/1.0 200 OK\r\n\r\n", &Method::GET);
    assert!(old.expect("an answer").expect("all of it").1);
  }

  #[test]
  fn refuses_answers_with_two_meanings() {
    for head in [
      "Content-Length: 5\r\nContent-Length: 6",
      "Content-Length: x",
      "Transfer-Encoding: gzip",
      "Transfer-Encoding: gzip, chunked",
      "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
    ] {
      let text = format!("HTTP/1.1 200 OK\r\n{head}\r\n\r\n");
      assert!(answer(&text, &Method::GET).is_err(), "{head}");
    }
    assert!(answer("SSH-2.0-x\r\n", &Method::GET).is_err());
  }

  #[test]
  fn leaves_out_what_the_connection_header_names() {
    let text = "HTTP/1.1 200 OK\r\nConnection: X-Secret, content-length\r\nx-secret: 1\r\n\
                content-length: 0\r\nx-other: 2\r\n\r\n";
    let answer = answer(text, &Method::GET).expect("an answer").expect("all");
    let left: Vec<bool> = (0..4).map(|number| answer.2.has(number)).collect();
    assert_eq!(left, [true, true, false, false]);
  }
}
