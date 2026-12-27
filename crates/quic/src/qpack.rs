//! Heads the way HTTP/3 sends them (RFC 9204), without the part that remembers earlier ones: we tell
//! clients that we have no room for it, and send nothing that they would have to remember. Every
//! head can be read alone then, whatever gets lost on the way.

use limentin_message::{Fields, huffman};

/// What both sides know from the start.
const KNOWN: [(&str, &str); 99] = [
  (":authority", ""),
  (":path", "/"),
  ("age", "0"),
  ("content-disposition", ""),
  ("content-length", "0"),
  ("cookie", ""),
  ("date", ""),
  ("etag", ""),
  ("if-modified-since", ""),
  ("if-none-match", ""),
  ("last-modified", ""),
  ("link", ""),
  ("location", ""),
  ("referer", ""),
  ("set-cookie", ""),
  (":method", "CONNECT"),
  (":method", "DELETE"),
  (":method", "GET"),
  (":method", "HEAD"),
  (":method", "OPTIONS"),
  (":method", "POST"),
  (":method", "PUT"),
  (":scheme", "http"),
  (":scheme", "https"),
  (":status", "103"),
  (":status", "200"),
  (":status", "304"),
  (":status", "404"),
  (":status", "503"),
  ("accept", "*/*"),
  ("accept", "application/dns-message"),
  ("accept-encoding", "gzip, deflate, br"),
  ("accept-ranges", "bytes"),
  ("access-control-allow-headers", "cache-control"),
  ("access-control-allow-headers", "content-type"),
  ("access-control-allow-origin", "*"),
  ("cache-control", "max-age=0"),
  ("cache-control", "max-age=2592000"),
  ("cache-control", "max-age=604800"),
  ("cache-control", "no-cache"),
  ("cache-control", "no-store"),
  ("cache-control", "public, max-age=31536000"),
  ("content-encoding", "br"),
  ("content-encoding", "gzip"),
  ("content-type", "application/dns-message"),
  ("content-type", "application/javascript"),
  ("content-type", "application/json"),
  ("content-type", "application/x-www-form-urlencoded"),
  ("content-type", "image/gif"),
  ("content-type", "image/jpeg"),
  ("content-type", "image/png"),
  ("content-type", "text/css"),
  ("content-type", "text/html; charset=utf-8"),
  ("content-type", "text/plain"),
  ("content-type", "text/plain;charset=utf-8"),
  ("range", "bytes=0-"),
  ("strict-transport-security", "max-age=31536000"),
  (
    "strict-transport-security",
    "max-age=31536000; includesubdomains",
  ),
  (
    "strict-transport-security",
    "max-age=31536000; includesubdomains; preload",
  ),
  ("vary", "accept-encoding"),
  ("vary", "origin"),
  ("x-content-type-options", "nosniff"),
  ("x-xss-protection", "1; mode=block"),
  (":status", "100"),
  (":status", "204"),
  (":status", "206"),
  (":status", "302"),
  (":status", "400"),
  (":status", "403"),
  (":status", "421"),
  (":status", "425"),
  (":status", "500"),
  ("accept-language", ""),
  ("access-control-allow-credentials", "FALSE"),
  ("access-control-allow-credentials", "TRUE"),
  ("access-control-allow-headers", "*"),
  ("access-control-allow-methods", "get"),
  ("access-control-allow-methods", "get, post, options"),
  ("access-control-allow-methods", "options"),
  ("access-control-expose-headers", "content-length"),
  ("access-control-request-headers", "content-type"),
  ("access-control-request-method", "get"),
  ("access-control-request-method", "post"),
  ("alt-svc", "clear"),
  ("authorization", ""),
  (
    "content-security-policy",
    "script-src 'none'; object-src 'none'; base-uri 'none'",
  ),
  ("early-data", "1"),
  ("expect-ct", ""),
  ("forwarded", ""),
  ("if-range", ""),
  ("origin", ""),
  ("purpose", "prefetch"),
  ("server", ""),
  ("timing-allow-origin", "*"),
  ("upgrade-insecure-requests", "1"),
  ("user-agent", ""),
  ("x-forwarded-for", ""),
  ("x-frame-options", "deny"),
  ("x-frame-options", "sameorigin"),
];

/// A head that nobody can read.
#[derive(Debug, Eq, PartialEq)]
pub struct Unreadable;

struct Rest<'a>(&'a [u8]);

impl<'a> Rest<'a> {
  fn byte(&mut self) -> Result<u8, Unreadable> {
    let (first, rest) = self.0.split_first().ok_or(Unreadable)?;
    self.0 = rest;
    Ok(*first)
  }

  /// A number that begins in the last `bits` bits of `first`.
  fn number(&mut self, first: u8, bits: u32) -> Result<usize, Unreadable> {
    let most = (1_usize << bits) - 1;
    let mut number = usize::from(first) & most;
    if number < most {
      return Ok(number);
    }
    // Nothing that we accept is longer than two million.
    for shift in [0, 7, 14] {
      let byte = self.byte()?;
      number += usize::from(byte & 0x7f) << shift;
      if byte & 0x80 == 0 {
        return Ok(number);
      }
    }
    Err(Unreadable)
  }

  /// Whether a text is squeezed, and its bytes. The length is in the last `bits` bits of `first`,
  /// behind the bit that says the other thing.
  fn text(&mut self, first: u8, bits: u32) -> Result<(bool, &'a [u8]), Unreadable> {
    let is_squeezed = first >> bits & 1 != 0;
    let length = self.number(first, bits)?;
    let (text, rest) = self.0.split_at_checked(length).ok_or(Unreadable)?;
    self.0 = rest;
    Ok((is_squeezed, text))
  }
}

fn put((is_squeezed, text): (bool, &[u8]), to: &mut Vec<u8>) -> Result<(), Unreadable> {
  if is_squeezed {
    return huffman::read(text, to).ok_or(Unreadable);
  }
  to.extend_from_slice(text);
  Ok(())
}

fn known(number: usize) -> Result<(&'static str, &'static str), Unreadable> {
  KNOWN.get(number).copied().ok_or(Unreadable)
}

pub fn read(block: &[u8], to: &mut Fields) -> Result<(), Unreadable> {
  let mut rest = Rest(block);
  let first = rest.byte()?;
  // It would need something that came before.
  if rest.number(first, 8)? != 0 {
    return Err(Unreadable);
  }
  let first = rest.byte()?;
  rest.number(first, 7)?;
  while !rest.0.is_empty() {
    let first = rest.byte()?;
    if first & 0xc0 == 0xc0 {
      let (name, value) = known(rest.number(first, 6)?)?;
      to.add(name.as_bytes(), value.as_bytes());
    } else if first & 0xd0 == 0x50 {
      let (name, _) = known(rest.number(first, 4)?)?;
      let value = rest.byte()?;
      let value = rest.text(value, 7)?;
      to.add_with(|to| put((false, name.as_bytes()), to), |to| put(value, to))?;
    } else if first & 0xe0 == 0x20 {
      let name = rest.text(first, 3)?;
      let value = rest.byte()?;
      let value = rest.text(value, 7)?;
      to.add_with(|to| put(name, to), |to| put(value, to))?;
    } else {
      return Err(Unreadable);
    }
  }
  Ok(())
}

fn write_number(first: u8, bits: u32, number: usize, to: &mut Vec<u8>) {
  let most = (1_usize << bits) - 1;
  let low = |number: usize| u8::try_from(number & 0xff).unwrap_or(0);
  if number < most {
    to.push(first | low(number));
    return;
  }
  to.push(first | low(most));
  let mut left = number - most;
  while left >= 128 {
    to.push(low(left & 0x7f) | 0x80);
    left >>= 7;
  }
  to.push(low(left));
}

/// The number of a header that both sides know with its value.
fn number_of_both(name: &[u8], value: &[u8]) -> Option<usize> {
  let number = match (name, value) {
    (b"age", b"0") => 2,
    (b"content-length", b"0") => 4,
    (b"accept-ranges", b"bytes") => 32,
    (b"access-control-allow-headers", b"cache-control") => 33,
    (b"access-control-allow-headers", b"content-type") => 34,
    (b"access-control-allow-origin", b"*") => 35,
    (b"cache-control", b"max-age=0") => 36,
    (b"cache-control", b"max-age=2592000") => 37,
    (b"cache-control", b"max-age=604800") => 38,
    (b"cache-control", b"no-cache") => 39,
    (b"cache-control", b"no-store") => 40,
    (b"cache-control", b"public, max-age=31536000") => 41,
    (b"content-encoding", b"br") => 42,
    (b"content-encoding", b"gzip") => 43,
    (b"content-type", b"application/dns-message") => 44,
    (b"content-type", b"application/javascript") => 45,
    (b"content-type", b"application/json") => 46,
    (b"content-type", b"application/x-www-form-urlencoded") => 47,
    (b"content-type", b"image/gif") => 48,
    (b"content-type", b"image/jpeg") => 49,
    (b"content-type", b"image/png") => 50,
    (b"content-type", b"text/css") => 51,
    (b"content-type", b"text/html; charset=utf-8") => 52,
    (b"content-type", b"text/plain") => 53,
    (b"content-type", b"text/plain;charset=utf-8") => 54,
    (b"strict-transport-security", b"max-age=31536000") => 56,
    (b"strict-transport-security", b"max-age=31536000; includesubdomains") => 57,
    (b"strict-transport-security", b"max-age=31536000; includesubdomains; preload") => 58,
    (b"vary", b"accept-encoding") => 59,
    (b"vary", b"origin") => 60,
    (b"x-content-type-options", b"nosniff") => 61,
    (b"x-xss-protection", b"1; mode=block") => 62,
    (b"access-control-allow-headers", b"*") => 75,
    (b"access-control-allow-methods", b"get") => 76,
    (b"access-control-allow-methods", b"get, post, options") => 77,
    (b"access-control-allow-methods", b"options") => 78,
    (b"alt-svc", b"clear") => 83,
    (b"content-security-policy", b"script-src 'none'; object-src 'none'; base-uri 'none'") => 85,
    (b"timing-allow-origin", b"*") => 93,
    (b"x-frame-options", b"deny") => 97,
    (b"x-frame-options", b"sameorigin") => 98,
    _ => return None,
  };
  Some(number)
}

fn number_of_name(name: &[u8]) -> Option<usize> {
  let number = match name {
    b"accept-ranges" => 32,
    b"access-control-allow-origin" => 35,
    b"access-control-allow-headers" => 33,
    b"access-control-allow-methods" => 76,
    b"age" => 2,
    b"alt-svc" => 83,
    b"cache-control" => 36,
    b"content-disposition" => 3,
    b"content-encoding" => 42,
    b"content-length" => 4,
    b"content-type" => 44,
    b"date" => 6,
    b"etag" => 7,
    b"last-modified" => 10,
    b"link" => 11,
    b"location" => 12,
    b"server" => 92,
    b"set-cookie" => 14,
    b"strict-transport-security" => 56,
    b"vary" => 59,
    b"x-content-type-options" => 61,
    b"x-xss-protection" => 62,
    b"x-frame-options" => 97,
    b"content-security-policy" => 85,
    b"timing-allow-origin" => 93,
    _ => return None,
  };
  Some(number)
}

fn number_of_status(status: u16) -> Option<usize> {
  let number = match status {
    103 => 24,
    200 => 25,
    304 => 26,
    404 => 27,
    503 => 28,
    100 => 63,
    204 => 64,
    206 => 65,
    302 => 66,
    400 => 67,
    403 => 68,
    421 => 69,
    425 => 70,
    500 => 71,
    _ => return None,
  };
  Some(number)
}

/// Every head begins with it.
pub fn begin(to: &mut Vec<u8>) {
  to.extend_from_slice(&[0, 0]);
}

pub fn write_status(status: u16, to: &mut Vec<u8>) {
  match number_of_status(status) {
    Some(number) => write_number(0xc0, 6, number, to),
    None => {
      write_number(0x50, 4, 24, to);
      let status = status.to_string();
      write_number(0, 7, status.len(), to);
      to.extend_from_slice(status.as_bytes());
    }
  }
}

/// `name` has no capital letters.
pub fn write_field(name: &[u8], value: &[u8], to: &mut Vec<u8>) {
  if let Some(number) = number_of_both(name, value) {
    return write_number(0xc0, 6, number, to);
  }
  match number_of_name(name) {
    Some(number) => write_number(0x50, 4, number, to),
    None => {
      write_number(0x20, 3, name.len(), to);
      to.extend_from_slice(name);
    }
  }
  write_number(0, 7, value.len(), to);
  to.extend_from_slice(value);
}

#[cfg(test)]
mod tests {
  use super::*;

  fn all(block: &[u8]) -> Result<Vec<(String, String)>, Unreadable> {
    let mut fields = Fields::new(100_000);
    read(block, &mut fields)?;
    let text = |text: &[u8]| String::from_utf8_lossy(text).into_owned();
    let fields = fields.iter();
    Ok(
      fields
        .map(|(name, value)| (text(name), text(value)))
        .collect(),
    )
  }

  #[test]
  fn reads_the_example_of_the_standard() {
    // RFC 9204, appendix B.1.
    let block = b"\0\0\x51\x0b/index.html";
    let path = (":path".to_owned(), "/index.html".to_owned());
    assert_eq!(all(block), Ok(vec![path]));
  }

  #[test]
  fn what_is_written_can_be_read() {
    let long = "x".repeat(5000);
    for (name, value) in KNOWN.into_iter().chain([
      ("x-own", "1"),
      ("server", "a"),
      ("cache-control", "private"),
      ("a-name-of-some-length", &long),
      ("x-empty", ""),
    ]) {
      let mut block = Vec::new();
      begin(&mut block);
      write_field(name.as_bytes(), value.as_bytes(), &mut block);
      assert_eq!(all(&block), Ok(vec![(name.to_owned(), value.to_owned())]));
    }
    for status in 100..600 {
      let mut block = Vec::new();
      begin(&mut block);
      write_status(status, &mut block);
      assert_eq!(
        all(&block),
        Ok(vec![(":status".to_owned(), status.to_string())])
      );
    }
  }

  #[test]
  fn refuses_what_nobody_can_read() {
    let refuse: [&[u8]; 12] = [
      b"",
      b"\0",
      // It needs something that came before.
      b"\x01\0",
      b"\0\0\x80",
      b"\0\0\x10",
      b"\0\0\x41\x01a",
      b"\0\0\0\0",
      // Known by nobody.
      b"\0\0\xff\x24",
      // Longer than the head.
      b"\0\0\x51\x0babc",
      b"\0\0\x23ab",
      b"\0\0\x51",
      // Bad code in a text.
      b"\0\0\x51\x81\x06",
    ];
    for block in refuse {
      assert_eq!(all(block), Err(Unreadable), "{block:x?}");
    }
    for block in [&b"\0\0"[..], b"\0\0\xff\x23", b"\0\0\x51\x81\x07"] {
      assert!(all(block).is_ok(), "{block:x?}");
    }
  }
}
