//! The pieces that everything travels in.

use bytes::{Buf, BufMut, Bytes, BytesMut};

const VERSION: u8 = 1;
const HEAD: usize = 8;
/// The server answers scripts in this role and no other.
const RESPONDER: u16 = 1;
const KEEP_CONNECTION: u8 = 1;
/// There is one request at a time on a connection, always with this number.
const REQUEST: u16 = 1;
/// A multiple of eight, so that no piece needs filling up.
pub const LONGEST: usize = 65_528;

const BEGIN: u8 = 1;
const END: u8 = 3;
const PARAMS: u8 = 4;
const INPUT: u8 = 5;
const OUTPUT: u8 = 6;
const TROUBLE: u8 = 7;

/// What a server says.
#[derive(Debug, Eq, PartialEq)]
pub enum Record {
  /// Of the answer.
  Output(Bytes),
  /// What went wrong in the script, for people.
  Trouble(Bytes),
  End(End),
  /// Something that we never asked for.
  Other,
}

/// Why a server is through with a request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum End {
  Done,
  /// It never began.
  Refused(&'static str),
}

/// What comes before everything else.
pub fn begin(out: &mut BytesMut, keep: bool) {
  head(out, BEGIN, 8);
  out.put_u16(RESPONDER);
  out.put_u8(if keep { KEEP_CONNECTION } else { 0 });
  out.put_bytes(0, 5);
}

/// All params, and the word that these were all.
pub fn params(out: &mut BytesMut, pairs: &[(String, String)]) {
  let mut whole = BytesMut::new();
  for (name, value) in pairs {
    for text in [name, value] {
      match u8::try_from(text.len()) {
        Ok(short @ 0..=127) => whole.put_u8(short),
        // A head of a request is never as long as this could say.
        _ => whole.put_u32(u32::try_from(text.len()).unwrap_or(0) | 1 << 31),
      }
    }
    whole.put_slice(name.as_bytes());
    whole.put_slice(value.as_bytes());
  }
  while !whole.is_empty() {
    let part = whole.split_to(whole.len().min(LONGEST));
    head(out, PARAMS, part.len());
    out.put_slice(&part);
  }
  head(out, PARAMS, 0);
}

/// The head of a piece of the body. Without a length, the body is over.
pub fn input(out: &mut BytesMut, length: usize) {
  head(out, INPUT, length.min(LONGEST));
}

fn head(out: &mut BytesMut, kind: u8, length: usize) {
  out.put_u8(VERSION);
  out.put_u8(kind);
  out.put_u16(REQUEST);
  out.put_u16(u16::try_from(length).unwrap_or(0));
  out.put_u16(0);
}

/// Takes the next record off the front, if it is there as a whole.
///
/// # Errors
/// When this can't be `FastCGI`.
pub fn read(from: &mut BytesMut) -> Result<Option<Record>, &'static str> {
  let mut head = from.as_ref();
  if head.len() < HEAD {
    return Ok(None);
  }
  let (version, kind) = (head.get_u8(), head.get_u8());
  let (request, length, filling) = (head.get_u16(), head.get_u16(), head.get_u8());
  if version != VERSION {
    return Err("it doesn't speak FastCGI");
  }
  let (length, filling) = (usize::from(length), usize::from(filling));
  if from.len() < HEAD + length + filling {
    return Ok(None);
  }
  from.advance(HEAD);
  let content = from.split_to(length).freeze();
  from.advance(filling);
  if request != REQUEST {
    return Ok(Some(Record::Other));
  }
  Ok(Some(match kind {
    OUTPUT => Record::Output(content),
    TROUBLE => Record::Trouble(content),
    END => match content.get(4) {
      Some(0) => Record::End(End::Done),
      Some(1) => Record::End(End::Refused("it takes one request at a time")),
      Some(2) => Record::End(End::Refused("it is overloaded")),
      Some(3) => Record::End(End::Refused("it runs no scripts")),
      _ => return Err("the end of an answer makes no sense"),
    },
    _ => Record::Other,
  }))
}

#[cfg(test)]
mod tests {
  use super::*;

  /// As a server would write it.
  fn record(kind: u8, content: &[u8], filling: u8) -> Vec<u8> {
    let length = u16::try_from(content.len()).expect("a short record");
    let mut out = vec![1, kind, 0, 1];
    out.extend(length.to_be_bytes());
    out.extend([filling, 0]);
    out.extend(content);
    out.extend(vec![0; usize::from(filling)]);
    out
  }

  #[test]
  fn the_beginning_and_the_params_are_written_as_the_specification_says() {
    let mut out = BytesMut::new();
    begin(&mut out, false);
    assert_eq!(
      out.as_ref(),
      [1, 1, 0, 1, 0, 8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]
    );
    let mut out = BytesMut::new();
    params(&mut out, &[("A".to_owned(), "bc".to_owned())]);
    let expected = [
      1, 4, 0, 1, 0, 5, 0, 0, 1, 2, b'A', b'b', b'c', 1, 4, 0, 1, 0, 0, 0, 0,
    ];
    assert_eq!(out.as_ref(), expected);
  }

  #[test]
  fn long_params_get_four_bytes_of_length_and_several_records() {
    let mut out = BytesMut::new();
    let value = "x".repeat(70_000);
    params(&mut out, &[("LONG".to_owned(), value.clone())]);
    let mut whole = Vec::new();
    let mut count = 0;
    while !out.is_empty() {
      let length = usize::from(u16::from_be_bytes([
        *out.get(4).expect("a head"),
        *out.get(5).expect("a head"),
      ]));
      out.advance(HEAD);
      whole.extend(out.split_to(length));
      count += 1;
    }
    assert_eq!(count, 3, "two pieces and the end");
    let start = [4, 0x80, 1, 0x11, 0x70, b'L', b'O', b'N', b'G'];
    assert_eq!(whole.strip_prefix(&start), Some(value.as_bytes()));
  }

  #[test]
  fn an_answer_is_read_no_matter_how_it_is_cut() {
    let mut sent = record(6, b"Status: 200\r\n\r\nhello", 3);
    sent.extend(record(7, b"a warning", 0));
    sent.extend(record(6, b"", 0));
    sent.extend(record(3, &[0, 0, 0, 0, 0, 0, 0, 0], 0));
    for cut in 0..=sent.len() {
      let (first, second) = sent.split_at(cut);
      let (mut buffer, mut all) = (BytesMut::new(), Vec::new());
      for part in [first, second] {
        buffer.extend_from_slice(part);
        while let Some(record) = read(&mut buffer).expect("good records") {
          all.push(record);
        }
      }
      let expected = [
        Record::Output(Bytes::from_static(b"Status: 200\r\n\r\nhello")),
        Record::Trouble(Bytes::from_static(b"a warning")),
        Record::Output(Bytes::new()),
        Record::End(End::Done),
      ];
      assert_eq!(all, expected, "cut at {cut}");
      assert!(buffer.is_empty());
    }
  }

  #[test]
  fn what_is_not_fastcgi_is_refused() {
    let read = |bytes: &[u8]| read(&mut BytesMut::from(bytes));
    assert!(read(b"HTTP/1.1 400 Bad Request\r\n").is_err());
    assert!(
      read(&record(3, &[0, 0], 0)).is_err(),
      "an end that is too short"
    );
    assert!(read(&record(3, &[0, 0, 0, 0, 9, 0, 0, 0], 0)).is_err());
    let overloaded = read(&record(3, &[0, 0, 0, 0, 2, 0, 0, 0], 0));
    assert_eq!(
      overloaded,
      Ok(Some(Record::End(End::Refused("it is overloaded"))))
    );
    let mut other = record(6, b"for somebody else", 0);
    *other.get_mut(3).expect("the number") = 7;
    assert_eq!(read(&other), Ok(Some(Record::Other)));
  }
}
