//! The heads of answers, as the client gets them.

use std::cell::RefCell;
use std::time::{SystemTime, UNIX_EPOCH};

use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use httparse::Header;
use limentin_workers::Buffer;

use crate::facts::{collect, find};
use crate::head::Left;

/// The head of an answer on its way to the rules about answers, and then to the client.
pub struct Head<'a> {
  pub status: StatusCode,
  /// Those of the server, without the ones in `left`.
  pub sent: &'a [Header<'a>],
  pub left: Left,
  /// Those of the gateway.
  pub own: Vec<(HeaderName, HeaderValue)>,
}

/// How the client finds the end of the body.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Framing {
  /// There is none.
  Nothing,
  /// The headers of the server say it already.
  Said,
  Length(usize),
  /// Nobody knows how long it will be.
  Unknown,
}

/// `X_User` is `X-User` for many programs.
fn is_same(name: &HeaderName, sent: &str) -> bool {
  let letter = |letter: u8| match letter {
    b'_' => b'-',
    other => other.to_ascii_lowercase(),
  };
  sent.len() == name.as_str().len() && sent.bytes().map(letter).eq(name.as_str().bytes())
}

impl Head<'_> {
  pub fn own(status: StatusCode) -> Self {
    Self {
      status,
      sent: &[],
      left: Left::default(),
      own: Vec::new(),
    }
  }

  pub fn add(&mut self, name: &HeaderName, value: HeaderValue) {
    self.own.push((name.clone(), value));
  }

  pub fn take_out(&mut self, name: &HeaderName) {
    take_out(self.sent, &mut self.left, name);
    self.own.retain(|(other, _)| other != name);
  }

  pub fn has(&self, name: &HeaderName) -> bool {
    let mut sent = self.sent.iter().enumerate();
    self.own.iter().any(|(other, _)| other == name)
      || sent.any(|(number, header)| {
        !self.left.has(number) && header.name.eq_ignore_ascii_case(name.as_str())
      })
  }

  pub fn location(&self) -> Option<&str> {
    let own = self.own.iter().find(|(name, _)| *name == header::LOCATION);
    match own {
      Some((_, value)) => value.to_str().ok(),
      None => std::str::from_utf8(find(self.sent, "location")?).ok(),
    }
  }

  pub fn collect(&self) -> HeaderMap {
    let mut all = collect(self.sent, self.left);
    all.extend(self.own.iter().cloned());
    all
  }

  /// All headers with their names and values.
  pub fn fields(&self) -> impl Iterator<Item = (&str, &[u8])> {
    let sent = self.sent.iter().enumerate();
    let sent = sent.filter(|(number, _)| !self.left.has(*number));
    let own = self.own.iter();
    sent
      .map(|(_, header)| (header.name, header.value))
      .chain(own.map(|(name, value)| (name.as_str(), value.as_bytes())))
  }

  pub fn write(&self, framing: Framing, has_date: bool, is_last: bool, to: &mut Buffer) {
    to.add(b"HTTP/1.1 ");
    let mut number = [0; 3];
    write_number(&mut number, self.status.as_u16());
    to.add(&number);
    to.add(b" ");
    to.add(
      self
        .status
        .canonical_reason()
        .unwrap_or("<none>")
        .as_bytes(),
    );
    to.add(b"\r\n");
    write_headers(self.sent, self.left, to);
    for (name, value) in &self.own {
      write_header(name.as_str(), value.as_bytes(), to);
    }
    match framing {
      Framing::Nothing | Framing::Said => {}
      Framing::Length(length) => write_header("content-length", length.to_string().as_bytes(), to),
      Framing::Unknown => to.add(b"transfer-encoding: chunked\r\n"),
    }
    if !has_date {
      with_date(|date| write_header("date", date.as_bytes(), to));
    }
    if is_last {
      to.add(b"connection: close\r\n");
    }
    to.add(b"\r\n");
  }
}

/// Marks the headers with this name.
pub fn take_out(headers: &[Header<'_>], left: &mut Left, name: &HeaderName) {
  for (number, header) in headers.iter().enumerate() {
    if is_same(name, header.name) {
      left.leave(number);
    }
  }
}

fn write_number(to: &mut [u8; 3], number: u16) {
  let mut rest = number;
  for digit in to.iter_mut().rev() {
    *digit = b'0' + u8::try_from(rest % 10).unwrap_or(0);
    rest /= 10;
  }
}

pub fn write_header(name: &str, value: &[u8], to: &mut Buffer) {
  to.add(name.as_bytes());
  to.add(b": ");
  to.add(value);
  to.add(b"\r\n");
}

pub fn write_headers(headers: &[Header<'_>], left: Left, to: &mut Buffer) {
  for (number, header) in headers.iter().enumerate() {
    if !left.has(number) {
      write_header(header.name, header.value, to);
    }
  }
}

/// Does something with the time as the headers have it.
pub fn with_date<T>(work: impl FnOnce(&str) -> T) -> T {
  thread_local! {
    static DATE: RefCell<(u64, String)> = const { RefCell::new((0, String::new())) };
  }
  let now = SystemTime::now();
  let seconds = now
    .duration_since(UNIX_EPOCH)
    .map_or(0, |time| time.as_secs());
  DATE.with_borrow_mut(|(at, text)| {
    if *at != seconds {
      *at = seconds;
      *text = httpdate::fmt_http_date(now);
    }
    work(text)
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  fn sent<'a>(headers: &[(&'a str, &'a str)]) -> Vec<Header<'a>> {
    let all = headers.iter();
    all
      .map(|(name, value)| Header {
        name,
        value: value.as_bytes(),
      })
      .collect()
  }

  #[test]
  fn writes_what_stays_and_what_is_new() {
    let headers = sent(&[("Server", "x"), ("X_Secret", "1"), ("Etag", "y")]);
    let mut head = Head {
      sent: &headers,
      ..Head::own(StatusCode::NOT_FOUND)
    };
    head.take_out(&HeaderName::from_static("x-secret"));
    head.add(&header::VARY, HeaderValue::from_static("*"));
    assert!(head.has(&header::ETAG) && head.has(&header::VARY));
    assert!(!head.has(&HeaderName::from_static("x-secret")));
    let mut to = Buffer::default();
    head.write(Framing::Length(12), true, true, &mut to);
    let wanted = "HTTP/1.1 404 Not Found\r\nServer: x\r\nEtag: y\r\nvary: *\r\n\
                  content-length: 12\r\nconnection: close\r\n\r\n";
    assert_eq!(std::str::from_utf8(to.bytes()), Ok(wanted));
  }

  #[test]
  fn an_answer_without_a_date_gets_one() {
    let mut to = Buffer::default();
    Head::own(StatusCode::OK).write(Framing::Unknown, false, false, &mut to);
    let text = String::from_utf8_lossy(to.bytes()).into_owned();
    let date = text.lines().find_map(|line| line.strip_prefix("date: "));
    let date = httpdate::parse_http_date(date.expect("a date")).expect("a good one");
    let age = SystemTime::now().duration_since(date).expect("in the past");
    assert!(age.as_secs() < 3);
    assert!(text.contains("transfer-encoding: chunked\r\n"));
  }
}
