//! The first message of a TLS client, read only as far as needed to know whom it wants to reach.
//! Whoever ends TLS checks all the rest.
//! <https://www.rfc-editor.org/rfc/rfc8446#section-4.1.2>

use std::fmt;
use std::io;

use tokio::io::{AsyncRead, AsyncReadExt};

const HANDSHAKE: u8 = 22;
const CLIENT_HELLO: u8 = 1;
const SERVER_NAME: u16 = 0;
const ALPN: u16 = 16;
const RECORD_HEAD: usize = 5;
const LARGEST_RECORD: usize = 16 * 1024;
/// Clients with post-quantum keys need about 2000 bytes, in one record or two.
const LARGEST_HELLO: usize = 32 * 1024;
const MOST_RECORDS: usize = 16;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Hello {
  /// The host that the client asks for, lowercase.
  pub host: Option<String>,
  /// What it offers to speak, such as `h2`.
  pub alpn: Vec<String>,
}

#[derive(Debug)]
pub enum HelloError {
  Read(io::Error),
  NotTls,
  /// It is TLS, but broken, or longer than any client needs.
  Invalid,
}

impl fmt::Display for HelloError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Read(error) => write!(f, "{error}"),
      Self::NotTls => f.write_str("it doesn't speak TLS"),
      Self::Invalid => f.write_str("its TLS handshake starts in a way that makes no sense"),
    }
  }
}

impl std::error::Error for HelloError {}

/// Reads until the message is complete. Everything that was read, maybe more than the message, is
/// added to `head`, for whoever really speaks TLS.
///
/// # Errors
/// When the connection breaks or starts with something else.
pub async fn read_hello<S: AsyncRead + Unpin>(
  stream: &mut S,
  head: &mut Vec<u8>,
) -> Result<Hello, HelloError> {
  loop {
    if let Some(message) = message(head)? {
      return parse(&message).ok_or(HelloError::Invalid);
    }
    if head.len() >= LARGEST_HELLO {
      return Err(HelloError::Invalid);
    }
    head.reserve(4096);
    if stream.read_buf(head).await.map_err(HelloError::Read)? == 0 {
      return Err(HelloError::Read(io::ErrorKind::UnexpectedEof.into()));
    }
  }
}

/// The message without its records, or `None` when something is still missing.
fn message(mut bytes: &[u8]) -> Result<Option<Vec<u8>>, HelloError> {
  let mut pieces = Vec::new();
  let mut there = 0;
  loop {
    match bytes.first() {
      None => return Ok(None),
      Some(&HANDSHAKE) => {}
      Some(_) if pieces.is_empty() => return Err(HelloError::NotTls),
      Some(_) => return Err(HelloError::Invalid),
    }
    let Some(([_, major, _, high, low], rest)) = bytes.split_first_chunk::<RECORD_HEAD>() else {
      return Ok(None);
    };
    let length = usize::from(u16::from_be_bytes([*high, *low]));
    let is_good = *major == 3 && (1..=LARGEST_RECORD).contains(&length);
    if !is_good || pieces.len() >= MOST_RECORDS {
      return Err(HelloError::Invalid);
    }
    let piece = rest.get(..length).unwrap_or(rest);
    there += piece.len();
    pieces.push(piece);
    // The head of the message may itself be cut in pieces.
    let start: Vec<u8> = pieces.iter().copied().flatten().take(4).copied().collect();
    if let [kind, a, b, c] = *start.as_slice() {
      let needed = usize::try_from(u32::from_be_bytes([0, a, b, c])).unwrap_or(usize::MAX);
      if kind != CLIENT_HELLO || needed > LARGEST_HELLO {
        return Err(HelloError::Invalid);
      }
      if there >= needed + 4 {
        let message = pieces.concat();
        return Ok(message.get(4..needed + 4).map(<[u8]>::to_vec));
      }
    }
    let Some(rest) = rest.get(length..) else {
      return Ok(None);
    };
    bytes = rest;
  }
}

/// Every length in it has to fit.
fn parse(message: &[u8]) -> Option<Hello> {
  let mut rest = Rest(message);
  // The version that nobody uses any more, and the random bytes.
  rest.take(2 + 32)?;
  let session = rest.short()?;
  let ciphers = rest.long()?;
  let compressions = rest.short()?;
  if session.0.len() > 32 || ciphers.0.is_empty() || compressions.0.is_empty() {
    return None;
  }
  let mut hello = Hello::default();
  if rest.0.is_empty() {
    // Very old clients have no extensions at all.
    return Some(hello);
  }
  let mut extensions = rest.long()?;
  if !rest.0.is_empty() {
    return None;
  }
  let (mut has_host, mut has_alpn) = (false, false);
  while !extensions.0.is_empty() {
    let kind = extensions.number()?;
    let mut content = extensions.long()?;
    match kind {
      // Twice would mean that we and the server could each believe another one.
      SERVER_NAME if std::mem::replace(&mut has_host, true) => return None,
      ALPN if std::mem::replace(&mut has_alpn, true) => return None,
      SERVER_NAME => hello.host = Some(host(&mut content)?),
      ALPN => {
        let mut names = content.long()?;
        while !names.0.is_empty() {
          let name = names.short()?;
          hello
            .alpn
            .push(String::from_utf8_lossy(name.0).into_owned());
        }
      }
      _ => {}
    }
  }
  Some(hello)
}

fn host(content: &mut Rest<'_>) -> Option<String> {
  let mut names = content.long()?;
  let kind = names.take(1)?;
  let name = names.long()?;
  let is_name = |byte: &u8| byte.is_ascii_alphanumeric() || b"-_.".contains(byte);
  let is_good = kind == [0]
    && names.0.is_empty()
    && content.0.is_empty()
    && (1..=255).contains(&name.0.len())
    && name.0.iter().all(is_name);
  let name = std::str::from_utf8(name.0).ok().filter(|_| is_good)?;
  Some(name.to_ascii_lowercase())
}

/// What is left to read.
struct Rest<'a>(&'a [u8]);

impl<'a> Rest<'a> {
  fn take(&mut self, count: usize) -> Option<&'a [u8]> {
    let (taken, rest) = self.0.split_at_checked(count)?;
    self.0 = rest;
    Some(taken)
  }

  fn number(&mut self) -> Option<u16> {
    let (number, rest) = self.0.split_first_chunk::<2>()?;
    self.0 = rest;
    Some(u16::from_be_bytes(*number))
  }

  /// Bytes with their length in one byte in front.
  fn short(&mut self) -> Option<Self> {
    let (length, rest) = self.0.split_first()?;
    self.0 = rest;
    self.take(usize::from(*length)).map(Rest)
  }

  /// Bytes with their length in two bytes in front.
  fn long(&mut self) -> Option<Self> {
    let length = self.number()?;
    self.take(usize::from(length)).map(Rest)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn long(bytes: &[u8]) -> Vec<u8> {
    let length = u16::try_from(bytes.len()).expect("a short one");
    [&length.to_be_bytes()[..], bytes].concat()
  }

  fn short(bytes: &[u8]) -> Vec<u8> {
    let length = u8::try_from(bytes.len()).expect("a very short one");
    [&[length][..], bytes].concat()
  }

  fn extension(kind: u16, content: &[u8]) -> Vec<u8> {
    [&kind.to_be_bytes()[..], &long(content)].concat()
  }

  fn server_name(name: &str) -> Vec<u8> {
    let entry = [&[0][..], &long(name.as_bytes())].concat();
    extension(SERVER_NAME, &long(&entry))
  }

  fn hello(extensions: &[Vec<u8>]) -> Vec<u8> {
    let body = [
      &[3, 3][..],
      &[7; 32],
      &short(&[1; 32]),
      &long(&[0x13, 1]),
      &short(&[0]),
      &long(&extensions.concat()),
    ]
    .concat();
    let length = u32::try_from(body.len()).expect("a length").to_be_bytes();
    [&[CLIENT_HELLO][..], &length[1..], &body].concat()
  }

  /// In records of `size` bytes.
  fn records(message: &[u8], size: usize) -> Vec<u8> {
    let record = |piece: &[u8]| [&[HANDSHAKE, 3, 1][..], &long(piece)].concat();
    message.chunks(size).flat_map(record).collect()
  }

  fn good() -> Vec<u8> {
    let names = [short(b"h2"), short(b"http/1.1")].concat();
    hello(&[
      extension(43, &[2, 3, 4]),
      server_name("Shop.example"),
      extension(ALPN, &long(&names)),
    ])
  }

  async fn read(bytes: &[u8]) -> Result<Hello, HelloError> {
    let mut head = Vec::new();
    let mut stream = bytes;
    let hello = read_hello(&mut stream, &mut head).await;
    assert!(bytes.starts_with(&head), "nothing is lost or changed");
    hello
  }

  #[tokio::test]
  async fn reads_the_host_and_the_protocols() {
    let expected = Hello {
      host: Some("shop.example".to_owned()),
      alpn: vec!["h2".to_owned(), "http/1.1".to_owned()],
    };
    for size in [good().len(), 20, 14] {
      let hello = read(&records(&good(), size)).await.expect("a hello");
      assert_eq!(hello, expected, "in records of {size} bytes");
    }
    let nothing = read(&records(&hello(&[]), 1000)).await.expect("a hello");
    assert_eq!(nothing, Hello::default());
  }

  #[tokio::test]
  async fn every_cut_is_missing_something_and_never_wrong() {
    let whole = records(&good(), 40);
    for end in 0..whole.len() {
      let result = read(&whole[..end]).await;
      assert!(matches!(result, Err(HelloError::Read(_))), "cut at {end}");
    }
  }

  #[tokio::test]
  async fn every_changed_byte_is_answered_without_a_panic() {
    let whole = records(&good(), 1000);
    for place in 0..whole.len() {
      for value in [0, 1, 0x7f, 0x80, 0xff] {
        let mut changed = whole.clone();
        changed[place] = value;
        let _ = read(&changed).await;
      }
    }
  }

  #[tokio::test]
  async fn refuses_what_is_no_tls_or_could_be_read_in_two_ways() {
    let plain = read(b"GET / HTTP/1.1\r\n\r\n").await;
    assert!(matches!(plain, Err(HelloError::NotTls)));
    let two_names = extension(
      SERVER_NAME,
      &long(&[&[0][..], &long(b"a"), &[0], &long(b"b")].concat()),
    );
    for extensions in [
      vec![server_name("a.com"), server_name("b.com")],
      vec![two_names],
      vec![server_name("a\0.com")],
      vec![server_name("")],
      vec![extension(ALPN, &[0, 9, 1])],
      vec![extension(ALPN, &[]), extension(ALPN, &[])],
    ] {
      let result = read(&records(&hello(&extensions), 1000)).await;
      assert!(matches!(result, Err(HelloError::Invalid)), "{extensions:?}");
    }
  }

  #[tokio::test]
  async fn refuses_what_is_longer_than_any_client_needs() {
    // It says that it has 60000 bytes.
    let long = [HANDSHAKE, 3, 1, 0, 4, CLIENT_HELLO, 0, 0xea, 0x60];
    assert!(matches!(read(&long).await, Err(HelloError::Invalid)));
    let many = records(&good(), 1);
    assert!(matches!(read(&many).await, Err(HelloError::Invalid)));
    let padding = extension(21, &vec![0; 20_000]);
    let big = records(&hello(&[padding, server_name("a.com")]), 10_000);
    let hello = read(&big).await.expect("a hello");
    assert_eq!(hello.host.as_deref(), Some("a.com"));
  }
}
