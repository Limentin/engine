//! Heads the way HTTP/2 sends them (RFC 7541): each side remembers headers that came before, so that
//! they only take a byte the next time.

use std::collections::VecDeque;

use limentin_message::{EXTRA, Fields, huffman};

/// How much both sides remember, in bytes. It is what everybody starts with.
pub const TABLE: usize = 4096;

/// What a head may be with everything in it that came before, in bytes. A block of 64 KB can stand
/// for 256 MB, which takes milliseconds to read. The limit for heads that somebody means is far below
/// it, and those get an answer.
const LARGEST_READ: usize = 1024 * 1024;

/// What both sides know from the start.
const KNOWN: [(&str, &str); 61] = [
  (":authority", ""),
  (":method", "GET"),
  (":method", "POST"),
  (":path", "/"),
  (":path", "/index.html"),
  (":scheme", "http"),
  (":scheme", "https"),
  (":status", "200"),
  (":status", "204"),
  (":status", "206"),
  (":status", "304"),
  (":status", "400"),
  (":status", "404"),
  (":status", "500"),
  ("accept-charset", ""),
  ("accept-encoding", "gzip, deflate"),
  ("accept-language", ""),
  ("accept-ranges", ""),
  ("accept", ""),
  ("access-control-allow-origin", ""),
  ("age", ""),
  ("allow", ""),
  ("authorization", ""),
  ("cache-control", ""),
  ("content-disposition", ""),
  ("content-encoding", ""),
  ("content-language", ""),
  ("content-length", ""),
  ("content-location", ""),
  ("content-range", ""),
  ("content-type", ""),
  ("cookie", ""),
  ("date", ""),
  ("etag", ""),
  ("expect", ""),
  ("expires", ""),
  ("from", ""),
  ("host", ""),
  ("if-match", ""),
  ("if-modified-since", ""),
  ("if-none-match", ""),
  ("if-range", ""),
  ("if-unmodified-since", ""),
  ("last-modified", ""),
  ("link", ""),
  ("location", ""),
  ("max-forwards", ""),
  ("proxy-authenticate", ""),
  ("proxy-authorization", ""),
  ("range", ""),
  ("referer", ""),
  ("refresh", ""),
  ("retry-after", ""),
  ("server", ""),
  ("set-cookie", ""),
  ("strict-transport-security", ""),
  ("transfer-encoding", ""),
  ("user-agent", ""),
  ("vary", ""),
  ("via", ""),
  ("www-authenticate", ""),
];

/// A head that nobody can read. The two sides don't remember the same any more, so the connection
/// has to end.
#[derive(Debug, Eq, PartialEq)]
pub struct Unreadable;

/// A header that came before.
struct Remembered {
  text: Box<[u8]>,
  /// How long its name is.
  name: usize,
}

impl Remembered {
  fn name(&self) -> &[u8] {
    self.text.get(..self.name).unwrap_or_default()
  }

  fn value(&self) -> &[u8] {
    self.text.get(self.name..).unwrap_or_default()
  }
}

/// Reads the heads that one client sends.
pub struct Reader {
  /// The newest is the first.
  table: VecDeque<Remembered>,
  size: usize,
  most: usize,
}

impl Default for Reader {
  fn default() -> Self {
    Self {
      table: VecDeque::new(),
      size: 0,
      most: TABLE,
    }
  }
}

/// The bytes of a head that are still to be read.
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

  fn text(&mut self) -> Result<Text<'a>, Unreadable> {
    let first = self.byte()?;
    let length = self.number(first, 7)?;
    let (text, rest) = self.0.split_at_checked(length).ok_or(Unreadable)?;
    self.0 = rest;
    Ok(if first & 0x80 == 0 {
      Text::Plain(text)
    } else {
      Text::Squeezed(text)
    })
  }
}

#[derive(Clone, Copy)]
enum Text<'a> {
  Plain(&'a [u8]),
  Squeezed(&'a [u8]),
}

impl Text<'_> {
  fn put(self, to: &mut Vec<u8>) -> Result<(), Unreadable> {
    match self {
      Self::Plain(text) => to.extend_from_slice(text),
      Self::Squeezed(text) => huffman::read(text, to).ok_or(Unreadable)?,
    }
    Ok(())
  }
}

impl Reader {
  /// Reads a whole head. What doesn't fit into `to` is still remembered for later ones.
  pub fn read(&mut self, block: &[u8], to: &mut Fields) -> Result<(), Unreadable> {
    let mut rest = Rest(block);
    let mut has_begun = false;
    let mut left = LARGEST_READ;
    while !rest.0.is_empty() {
      let first = rest.byte()?;
      if first & 0x80 != 0 {
        let number = rest.number(first, 7)?;
        let (name, value) = self.find(number)?;
        let size = name.len() + value.len() + EXTRA;
        left = left.checked_sub(size).ok_or(Unreadable)?;
        to.add(name, value);
      } else if first & 0xe0 == 0x20 {
        // The client remembers less from now on, or more again.
        let most = rest.number(first, 5)?;
        if has_begun || most > TABLE {
          return Err(Unreadable);
        }
        self.most = most;
        self.forget(0);
        continue;
      } else {
        let is_kept = first & 0x40 != 0;
        let number = rest.number(first, if is_kept { 6 } else { 4 })?;
        let known = match number {
          0 => 0,
          _ => self.find(number)?.0.len(),
        };
        left = left.checked_sub(known + EXTRA).ok_or(Unreadable)?;
        self.read_new(number, &mut rest, is_kept, to)?;
      }
      has_begun = true;
    }
    Ok(())
  }

  fn read_new(
    &mut self,
    number: usize,
    rest: &mut Rest<'_>,
    is_kept: bool,
    to: &mut Fields,
  ) -> Result<(), Unreadable> {
    let name = if number == 0 {
      Name::New(rest.text()?)
    } else {
      Name::Known(self.find(number)?.0)
    };
    let put_name = |to: &mut Vec<u8>| match name {
      Name::New(text) => text.put(to),
      Name::Known(name) => {
        to.extend_from_slice(name);
        Ok(())
      }
    };
    let value = rest.text()?;
    if !is_kept {
      return to.add_with(put_name, |to| value.put(to));
    }
    let mut text = Vec::with_capacity(64);
    put_name(&mut text)?;
    let name = text.len();
    value.put(&mut text)?;
    let (name_text, value_text) = text.split_at_checked(name).ok_or(Unreadable)?;
    to.add(name_text, value_text);
    self.remember(Remembered {
      text: text.into_boxed_slice(),
      name,
    });
    Ok(())
  }

  fn find(&self, number: usize) -> Result<(&[u8], &[u8]), Unreadable> {
    let at = number.checked_sub(1).ok_or(Unreadable)?;
    if let Some((name, value)) = KNOWN.get(at) {
      return Ok((name.as_bytes(), value.as_bytes()));
    }
    let found = self.table.get(at - KNOWN.len()).ok_or(Unreadable)?;
    Ok((found.name(), found.value()))
  }

  fn remember(&mut self, new: Remembered) {
    let size = new.text.len() + EXTRA;
    self.forget(size);
    if size <= self.most {
      self.size += size;
      self.table.push_front(new);
    }
  }

  /// Makes room for something with this size.
  fn forget(&mut self, size: usize) {
    while self.size + size > self.most
      && let Some(oldest) = self.table.pop_back()
    {
      self.size -= oldest.text.len() + EXTRA;
    }
  }
}

enum Name<'a> {
  New(Text<'a>),
  Known(&'a [u8]),
}

/// Writes the heads for one client.
pub struct Writer {
  /// What the client remembers, the newest first. Short ones only, and only those that come again.
  table: VecDeque<Remembered>,
  /// A number for each of them that is quick to compare.
  marks: VecDeque<u32>,
  size: usize,
  most: usize,
  /// The client has to hear of a change first.
  has_changed: bool,
}

impl Default for Writer {
  fn default() -> Self {
    Self {
      table: VecDeque::new(),
      marks: VecDeque::new(),
      size: 0,
      most: TABLE,
      has_changed: false,
    }
  }
}

/// Longer ones are sent as they are.
const LONGEST_KEPT: usize = 512;

/// Headers with another value in each answer, and those that are nobody's business but the client's.
fn is_worth_it(name: &[u8]) -> bool {
  !matches!(
    name,
    b"content-length"
      | b"date"
      | b"etag"
      | b"last-modified"
      | b"set-cookie"
      | b"expires"
      | b"age"
      | b"location"
      | b"content-range"
      | b"x-request-id"
      | b"traceparent"
      | b"authorization"
      | b"www-authenticate"
  )
}

/// The number of a name among those that both sides know.
fn number_of(name: &[u8]) -> usize {
  match name {
    b"accept-ranges" => 18,
    b"access-control-allow-origin" => 20,
    b"age" => 21,
    b"allow" => 22,
    b"cache-control" => 24,
    b"content-disposition" => 25,
    b"content-encoding" => 26,
    b"content-language" => 27,
    b"content-length" => 28,
    b"content-location" => 29,
    b"content-range" => 30,
    b"content-type" => 31,
    b"date" => 33,
    b"etag" => 34,
    b"expires" => 36,
    b"last-modified" => 44,
    b"link" => 45,
    b"location" => 46,
    b"retry-after" => 53,
    b"server" => 54,
    b"set-cookie" => 55,
    b"strict-transport-security" => 56,
    b"vary" => 59,
    b"via" => 60,
    b"www-authenticate" => 61,
    _ => 0,
  }
}

fn mark(name: &[u8], value: &[u8]) -> u32 {
  let add =
    |mark: u32, byte: &u8| (mark.rotate_left(5) ^ u32::from(*byte)).wrapping_mul(0x9e37_79b9);
  let ends = value.iter().take(8).chain(value.iter().rev().take(8));
  let mark = name.iter().take(4).chain(ends).fold(0, add);
  mark ^ u32::try_from(name.len() << 16 | value.len() & 0xffff).unwrap_or(0)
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

fn write_text(text: &[u8], to: &mut Vec<u8>) {
  write_number(0, 7, text.len(), to);
  to.extend_from_slice(text);
}

impl Writer {
  /// The client remembers at most so many bytes.
  pub fn limit(&mut self, most: usize) {
    let most = most.min(TABLE);
    if most != self.most {
      self.most = most;
      self.has_changed = true;
      self.forget(0);
    }
  }

  /// Has to come before the first header.
  pub fn begin(&mut self, to: &mut Vec<u8>) {
    if std::mem::take(&mut self.has_changed) {
      write_number(0x20, 5, self.most, to);
    }
  }

  /// Begins the head of an answer.
  pub fn status(&mut self, status: u16, to: &mut Vec<u8>) {
    self.begin(to);
    let known = match status {
      200 => 8,
      204 => 9,
      206 => 10,
      304 => 11,
      400 => 12,
      404 => 13,
      500 => 14,
      _ => {
        write_number(0, 4, 8, to);
        return write_text(status.to_string().as_bytes(), to);
      }
    };
    to.push(0x80 | known);
  }

  /// `name` has no capital letters.
  pub fn field(&mut self, name: &[u8], value: &[u8], to: &mut Vec<u8>) {
    let size = name.len() + value.len() + EXTRA;
    let is_kept = size <= LONGEST_KEPT && size <= self.most && is_worth_it(name);
    let mut first = 0;
    if is_kept {
      let mark = mark(name, value);
      let all = self.marks.iter().zip(&self.table).enumerate();
      for (at, (other, remembered)) in all {
        if *other == mark && remembered.name() == name && remembered.value() == value {
          return write_number(0x80, 7, KNOWN.len() + 1 + at, to);
        }
      }
      self.forget(size);
      self.size += size;
      self.marks.push_front(mark);
      self.table.push_front(Remembered {
        text: [name, value].concat().into_boxed_slice(),
        name: name.len(),
      });
      first = 0x40;
    }
    let number = number_of(name);
    write_number(first, if is_kept { 6 } else { 4 }, number, to);
    if number == 0 {
      write_text(name, to);
    }
    write_text(value, to);
  }

  fn forget(&mut self, size: usize) {
    while self.size + size > self.most
      && let Some(oldest) = self.table.pop_back()
    {
      self.marks.pop_back();
      self.size -= oldest.text.len() + EXTRA;
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  type Texts = Vec<(String, String)>;

  fn read(reader: &mut Reader, block: &[u8]) -> Result<Texts, Unreadable> {
    let mut fields = Fields::new(64 * 1024);
    reader.read(block, &mut fields)?;
    let text = |text: &[u8]| String::from_utf8_lossy(text).into_owned();
    Ok(
      fields
        .iter()
        .map(|(name, value)| (text(name), text(value)))
        .collect(),
    )
  }

  fn texts(all: &[(&str, &str)]) -> Texts {
    let owned = |(name, value): &(&str, &str)| ((*name).to_owned(), (*value).to_owned());
    all.iter().map(owned).collect()
  }

  fn bytes(hex: &str) -> Vec<u8> {
    let digits: Vec<u32> = hex.chars().filter_map(|digit| digit.to_digit(16)).collect();
    let (pairs, _) = digits.as_chunks::<2>();
    let byte = |[high, low]: &[u32; 2]| u8::try_from(high * 16 + low).expect("a byte");
    pairs.iter().map(byte).collect()
  }

  #[test]
  fn reads_the_requests_of_the_standard() {
    // RFC 7541, appendix C.4: three requests, squeezed, on one connection.
    let mut reader = Reader::default();
    let first = read(&mut reader, &bytes("828684418cf1e3c2e5f23a6ba0ab90f4ff"));
    let begin = [(":method", "GET"), (":scheme", "http"), (":path", "/")];
    let host = (":authority", "www.example.com");
    let whole = |rest: &[(&str, &str)]| Ok(texts(&[&begin[..], &[host], rest].concat()));
    assert_eq!(first, whole(&[]));
    let second = read(&mut reader, &bytes("828684be5886a8eb10649cbf"));
    assert_eq!(second, whole(&[("cache-control", "no-cache")]));
    let third = "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf";
    let last = [
      (":method", "GET"),
      (":scheme", "https"),
      (":path", "/index.html"),
      host,
      ("custom-key", "custom-value"),
    ];
    assert_eq!(read(&mut reader, &bytes(third)), Ok(texts(&last)));
    assert_eq!(reader.size, 164);
  }

  #[test]
  fn forgets_the_oldest_when_there_is_no_room() {
    let mut reader = Reader::default();
    let mut block = vec![];
    // Room for two of these.
    write_number(0x20, 5, 2 * (EXTRA + 2), &mut block);
    for value in ["1", "2", "3"] {
      block.push(0x40);
      write_text(b"a", &mut block);
      write_text(value.as_bytes(), &mut block);
    }
    block.extend([0x80 | 62, 0x80 | 63]);
    let all = [("a", "1"), ("a", "2"), ("a", "3"), ("a", "3"), ("a", "2")];
    assert_eq!(read(&mut reader, &block), Ok(texts(&all)));
    assert_eq!(read(&mut reader, &[0x80 | 64]), Err(Unreadable));
  }

  #[test]
  fn refuses_what_nobody_can_read() {
    let refuse = [
      // A number that isn't used.
      vec![0x80],
      // Something that was never said.
      vec![0x80 | 62],
      // A table that is larger than we allow.
      bytes("3fe21f"),
      // A change of the table in the middle.
      vec![0x82, 0x20],
      // A number without an end, and one that is too large.
      vec![0xff],
      vec![0xff, 0xff, 0xff, 0xff, 0xff, 0x01],
      // Texts that are longer than the head.
      vec![0x40, 0x05, b'a'],
      vec![0x40, 0x01, b'a', 0x05, b'b'],
      vec![0x40, 0x01],
      // Bad code in a text.
      vec![0x40, 0x81, 0b0000_0110, 0x00],
    ];
    for block in refuse {
      assert_eq!(
        read(&mut Reader::default(), &block),
        Err(Unreadable),
        "{block:x?}"
      );
    }
    // The same without the mistake.
    let good: [&[u8]; 4] = [
      &[0x82],
      &bytes("3fe11f"),
      &[0x20, 0x82],
      &[0x40, 1, b'a', 1, b'b'],
    ];
    for block in good {
      assert!(read(&mut Reader::default(), block).is_ok(), "{block:x?}");
    }
  }

  #[test]
  fn a_head_that_is_too_long_still_counts_for_the_next_one() {
    let mut reader = Reader::default();
    let mut block = vec![0x40];
    write_text(b"a", &mut block);
    write_text(b"1", &mut block);
    let mut fields = Fields::new(10);
    assert_eq!(reader.read(&block, &mut fields), Ok(()));
    assert!(fields.is_too_long() && fields.is_empty());
    assert_eq!(read(&mut reader, &[0x80 | 62]), Ok(texts(&[("a", "1")])));
  }

  #[test]
  fn what_is_written_can_be_read() {
    let (mut writer, mut reader) = (Writer::default(), Reader::default());
    let long = "x".repeat(5000);
    let heads: [(u16, Vec<(&str, &str)>); 4] = [
      (
        200,
        vec![("server", "a"), ("content-length", "12"), ("x-own", "1")],
      ),
      (
        200,
        vec![("server", "a"), ("content-length", "13"), ("x-own", "1")],
      ),
      (
        418,
        vec![("server", "b"), ("x-long", &long), ("x-own", "2")],
      ),
      (404, vec![("x-own", "1"), ("set-cookie", "secret")]),
    ];
    let mut sizes = vec![];
    for (round, (status, fields)) in heads.iter().enumerate() {
      if round == 2 {
        writer.limit(100);
      }
      let mut block = vec![];
      writer.status(*status, &mut block);
      for (name, value) in fields {
        writer.field(name.as_bytes(), value.as_bytes(), &mut block);
      }
      sizes.push(block.len());
      let status = status.to_string();
      let all = [&[(":status", status.as_str())][..], fields].concat();
      assert_eq!(read(&mut reader, &block), Ok(texts(&all)));
      assert_eq!(reader.size, writer.size);
    }
    // One byte for each header that came before, and five for the length.
    assert_eq!(sizes.get(1), Some(&(1 + 1 + 5 + 1)));
  }

  #[test]
  fn many_different_headers_stay_readable() {
    let (mut writer, mut reader) = (Writer::default(), Reader::default());
    for number in 0..2000 {
      let value = (number * 7919 % 211).to_string();
      let mut block = vec![];
      writer.status(200, &mut block);
      writer.field(b"x-number", value.as_bytes(), &mut block);
      let all = [(":status", "200"), ("x-number", value.as_str())];
      assert_eq!(read(&mut reader, &block), Ok(texts(&all)));
    }
  }
}
