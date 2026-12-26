//! What the gateway and an endpoint picker say to each other: the Endpoint Picker Protocol 1.0 of
//! the Gateway API Inference Extension. It is the protocol for external processing of Envoy, of
//! which this knows only what a picker uses. A picker looks at a request to a model and says which
//! server should answer it.

use std::net::SocketAddr;

use bytes::{Buf, Bytes, BytesMut};

pub const PICKER_PATH: &str = "/envoy.service.ext_proc.v3.ExternalProcessor/Process";
/// The header in which a picker names the servers.
pub const PICKED: &str = "x-gateway-destination-endpoint";
const SERVED: &str = "x-gateway-destination-endpoint-served";
const NAMESPACE: &str = "envoy.lb";

/// Of one message. A server with gRPC takes no more than 4 MiB, unless somebody changes it.
const LARGEST_PIECE: usize = 60 * 1024;
const LARGEST_MESSAGE: usize = 16 * 1024 * 1024;
/// Both sides send bodies whenever they have a piece, and neither waits for the other.
const FULL_DUPLEX: u64 = 4;

// The fields of a request and of its answer.
const REQUEST_HEADERS: u32 = 2;
const RESPONSE_HEADERS: u32 = 3;
const REQUEST_BODY: u32 = 4;
const RESPONSE_BODY: u32 = 5;
const METADATA: u32 = 8;
const PROTOCOL: u32 = 11;

/// Writes messages of protobuf.
#[derive(Default)]
struct Writer(Vec<u8>);

impl Writer {
  fn varint(&mut self, mut value: u64) {
    while value >= 0x80 {
      self.0.push(value.to_le_bytes()[0] | 0x80);
      value >>= 7;
    }
    self.0.push(value.to_le_bytes()[0]);
  }

  fn number(mut self, field: u32, value: u64) -> Self {
    self.varint(u64::from(field) << 3);
    self.varint(value);
    self
  }

  fn bytes(mut self, field: u32, value: &[u8]) -> Self {
    self.varint(u64::from(field) << 3 | 2);
    self.varint(value.len() as u64);
    self.0.extend_from_slice(value);
    self
  }

  fn message(self, field: u32, message: &Self) -> Self {
    self.bytes(field, &message.0)
  }

  /// As gRPC sends it.
  fn framed(self) -> Bytes {
    let length = u32::try_from(self.0.len()).unwrap_or(u32::MAX);
    let mut frame = vec![0];
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(&self.0);
    frame.into()
  }
}

fn headers<'a>(all: impl Iterator<Item = (&'a str, &'a [u8])>, is_all: bool) -> Writer {
  let mut map = Writer::default();
  for (name, value) in all {
    let header = Writer::default().bytes(1, name.as_bytes()).bytes(3, value);
    map = map.message(1, &header);
  }
  let head = Writer::default().message(1, &map);
  if is_all { head.number(3, 1) } else { head }
}

/// The first message, with the names of HTTP/2 such as `:path` for what isn't a header.
/// `is_all`: no body follows.
pub fn tell_request<'a>(all: impl Iterator<Item = (&'a str, &'a [u8])>, is_all: bool) -> Bytes {
  let modes = Writer::default()
    .number(1, FULL_DUPLEX)
    .number(2, FULL_DUPLEX);
  Writer::default()
    .message(REQUEST_HEADERS, &headers(all, is_all))
    .message(PROTOCOL, &modes)
    .framed()
}

/// The head of an answer, and which server gave it.
pub fn tell_answer<'a>(
  all: impl Iterator<Item = (&'a str, &'a [u8])>,
  is_all: bool,
  server: SocketAddr,
) -> Bytes {
  let entry = |name: &str, value: &Writer| {
    let entry = Writer::default().bytes(1, name.as_bytes());
    Writer::default().message(1, &entry.message(2, value))
  };
  let text = Writer::default().bytes(3, server.to_string().as_bytes());
  Writer::default()
    .message(RESPONSE_HEADERS, &headers(all, is_all))
    .message(METADATA, &entry(NAMESPACE, &entry(SERVED, &text)))
    .framed()
}

fn tell_body(field: u32, body: &[u8], is_last: bool) -> Vec<Bytes> {
  let mut pieces = body.chunks(LARGEST_PIECE).peekable();
  let mut messages = Vec::new();
  if pieces.peek().is_none() && is_last {
    let last = Writer::default().number(2, 1);
    messages.push(Writer::default().message(field, &last).framed());
  }
  while let Some(piece) = pieces.next() {
    let mut message = Writer::default().bytes(1, piece);
    if is_last && pieces.peek().is_none() {
      message = message.number(2, 1);
    }
    messages.push(Writer::default().message(field, &message).framed());
  }
  messages
}

/// The whole body of a request.
#[must_use]
pub fn tell_request_body(body: &[u8]) -> Vec<Bytes> {
  tell_body(REQUEST_BODY, body, true)
}

/// A piece of the body of an answer.
#[must_use]
pub fn tell_answer_body(piece: &[u8], is_last: bool) -> Vec<Bytes> {
  tell_body(RESPONSE_BODY, piece, is_last)
}

enum Value<'a> {
  Number(u64),
  Bytes(&'a [u8]),
  Other,
}

/// Reads the fields of a message. It ends early when the message is broken, and `is_broken` says so.
struct Reader<'a> {
  rest: &'a [u8],
  is_broken: bool,
}

impl<'a> Reader<'a> {
  fn new(rest: &'a [u8]) -> Self {
    let is_broken = false;
    Self { rest, is_broken }
  }

  fn varint(&mut self) -> Option<u64> {
    let mut value = 0_u64;
    for shift in (0..64).step_by(7) {
      let (byte, rest) = self.rest.split_first()?;
      self.rest = rest;
      value |= u64::from(byte & 0x7f) << shift;
      if byte & 0x80 == 0 {
        return Some(value);
      }
    }
    None
  }

  fn take(&mut self, length: usize) -> Option<&'a [u8]> {
    let (taken, rest) = self.rest.split_at_checked(length)?;
    self.rest = rest;
    Some(taken)
  }

  fn field(&mut self) -> Option<(u64, Value<'a>)> {
    let key = self.varint()?;
    let value = match key & 7 {
      0 => Value::Number(self.varint()?),
      1 => self.take(8).map(|_| Value::Other)?,
      2 => {
        let length = usize::try_from(self.varint()?).ok()?;
        Value::Bytes(self.take(length)?)
      }
      5 => self.take(4).map(|_| Value::Other)?,
      _ => return None,
    };
    Some((key >> 3, value))
  }
}

impl<'a> Iterator for Reader<'a> {
  type Item = (u64, Value<'a>);

  fn next(&mut self) -> Option<Self::Item> {
    if self.rest.is_empty() || self.is_broken {
      return None;
    }
    let field = self.field();
    self.is_broken = field.is_none();
    field
  }
}

type Read<T> = Result<T, String>;

/// Hands each field to `each`.
fn read<'a>(message: &'a [u8], mut each: impl FnMut(u64, Value<'a>) -> Read<()>) -> Read<()> {
  let mut reader = Reader::new(message);
  for (field, value) in reader.by_ref() {
    each(field, value)?;
  }
  if reader.is_broken {
    return Err("a message of the picker is broken".to_owned());
  }
  Ok(())
}

/// A change to the headers of a request, or to those of an answer that the picker gives itself.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HeaderChanges {
  /// Name, value and whether it comes next to those that are there.
  pub set: Vec<(String, Vec<u8>, bool)>,
  pub remove: Vec<String>,
}

/// What a picker said.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Verdict {
  /// It isn't done yet.
  Wait,
  Go,
  /// It answers instead of a server.
  Refuse {
    status: u16,
    body: Bytes,
  },
}

/// Puts together what a picker says about one request.
#[derive(Debug, Default)]
pub struct Hearing {
  buffer: BytesMut,
  pub changes: HeaderChanges,
  by_metadata: Option<String>,
  has_head: bool,
  body: Vec<u8>,
  has_body: bool,
  refusal: Option<(u16, Bytes)>,
}

impl Hearing {
  /// `has_body`: whether the request has none, so that nothing has to come back.
  #[must_use]
  pub fn new(is_without_body: bool) -> Self {
    Self {
      has_body: is_without_body,
      ..Self::default()
    }
  }

  /// # Errors
  /// When it isn't what a picker says.
  pub fn hear(&mut self, data: &[u8]) -> Result<Verdict, String> {
    self.buffer.extend_from_slice(data);
    while let Some(message) = self.next_message()? {
      self.read_response(&message)?;
      if let Some((status, body)) = self.refusal.take() {
        return Ok(Verdict::Refuse { status, body });
      }
    }
    let is_done = self.has_head && self.has_body;
    Ok(if is_done { Verdict::Go } else { Verdict::Wait })
  }

  fn next_message(&mut self) -> Result<Option<Bytes>, String> {
    let Some((head, rest)) = self.buffer.split_first_chunk::<5>() else {
      return Ok(None);
    };
    let [packed, a, b, c, d] = *head;
    let length = usize::try_from(u32::from_be_bytes([a, b, c, d])).unwrap_or(usize::MAX);
    if packed != 0 {
      return Err("the picker packs its messages".to_owned());
    }
    if length > LARGEST_MESSAGE {
      return Err("a message of the picker is too long".to_owned());
    }
    if rest.len() < length {
      return Ok(None);
    }
    self.buffer.advance(head.len());
    Ok(Some(self.buffer.split_to(length).freeze()))
  }

  fn read_response(&mut self, message: &[u8]) -> Read<()> {
    read(message, |field, value| {
      let Value::Bytes(value) = value else {
        return Ok(());
      };
      match field {
        1 => {
          self.has_head = true;
          self.read_common(value)
        }
        3 => self.read_common(value),
        7 => self.read_refusal(value),
        8 => self.read_metadata(value),
        _ => Ok(()),
      }
    })
  }

  /// A `HeadersResponse` or `BodyResponse`.
  fn read_common(&mut self, message: &[u8]) -> Read<()> {
    read(message, |field, value| match (field, value) {
      (1, Value::Bytes(common)) => read(common, |field, value| match (field, value) {
        (2, Value::Bytes(changes)) => read_changes(changes, &mut self.changes),
        (3, Value::Bytes(change)) => self.read_body(change),
        _ => Ok(()),
      }),
      _ => Ok(()),
    })
  }

  fn read_body(&mut self, message: &[u8]) -> Read<()> {
    let (body, has_body) = (&mut self.body, &mut self.has_body);
    read(message, |field, value| {
      match (field, value) {
        (1, Value::Bytes(whole)) => {
          whole.clone_into(body);
          *has_body = true;
        }
        (2, Value::Number(1)) => {
          body.clear();
          *has_body = true;
        }
        (3, Value::Bytes(piece)) => read(piece, |field, value| {
          match (field, value) {
            (1, Value::Bytes(piece)) => body.extend_from_slice(piece),
            (2 | 3, Value::Number(1)) => *has_body = true,
            _ => {}
          }
          Ok(())
        })?,
        _ => {}
      }
      if body.len() > LARGEST_MESSAGE.saturating_mul(4) {
        return Err("the body from the picker is too long".to_owned());
      }
      Ok(())
    })
  }

  fn read_refusal(&mut self, message: &[u8]) -> Read<()> {
    let (mut status, mut text) = (200, Bytes::new());
    read(message, |field, value| {
      match (field, value) {
        (1, Value::Bytes(message)) => read(message, |field, value| {
          if let (1, Value::Number(code)) = (field, value) {
            status = u16::try_from(code).unwrap_or(0);
          }
          Ok(())
        })?,
        (3, Value::Bytes(body)) => text = Bytes::copy_from_slice(body),
        _ => {}
      }
      Ok(())
    })?;
    self.refusal = Some((status, text));
    Ok(())
  }

  fn read_metadata(&mut self, message: &[u8]) -> Read<()> {
    read_struct(message, |name, value| match value {
      Meta::Struct(inner) if name == NAMESPACE.as_bytes() => read_struct(inner, |name, value| {
        if let Meta::Text(text) = value
          && name == PICKED.as_bytes()
        {
          self.by_metadata = Some(String::from_utf8_lossy(text).into_owned());
        }
        Ok(())
      }),
      _ => Ok(()),
    })
  }

  /// The servers that it picked, the best one first.
  #[must_use]
  pub fn picked(&self) -> Vec<SocketAddr> {
    let headers = self.changes.set.iter().rev();
    let header = headers
      .filter(|(name, ..)| name.eq_ignore_ascii_case(PICKED))
      .map(|(_, value, _)| String::from_utf8_lossy(value).into_owned())
      .next();
    let all = header.or_else(|| self.by_metadata.clone());
    let all = all.unwrap_or_default();
    all.split(',').flat_map(|one| one.trim().parse()).collect()
  }

  /// The body that a server should get.
  #[must_use]
  pub fn into_body(self) -> Bytes {
    self.body.into()
  }
}

fn read_changes(message: &[u8], changes: &mut HeaderChanges) -> Read<()> {
  read(message, |field, value| {
    match (field, value) {
      (1, Value::Bytes(option)) => {
        let (mut name, mut text, mut is_added) = (String::new(), Vec::new(), false);
        read(option, |field, value| {
          match (field, value) {
            (1, Value::Bytes(header)) => read(header, |field, value| {
              match (field, value) {
                (1, Value::Bytes(value)) => name = String::from_utf8_lossy(value).into_owned(),
                (2 | 3, Value::Bytes(value)) => value.clone_into(&mut text),
                _ => {}
              }
              Ok(())
            })?,
            (2, Value::Bytes(value)) => read(value, |field, value| {
              is_added |= matches!((field, value), (1, Value::Number(1)));
              Ok(())
            })?,
            _ => {}
          }
          Ok(())
        })?;
        changes.set.push((name, text, is_added));
      }
      (2, Value::Bytes(name)) => changes
        .remove
        .push(String::from_utf8_lossy(name).into_owned()),
      _ => {}
    }
    Ok(())
  })
}

enum Meta<'a> {
  Text(&'a [u8]),
  Struct(&'a [u8]),
}

/// The texts and structs in a `google.protobuf.Struct`.
fn read_struct<'a>(
  message: &'a [u8],
  mut each: impl FnMut(&'a [u8], Meta<'a>) -> Read<()>,
) -> Read<()> {
  read(message, |field, value| {
    let (1, Value::Bytes(entry)) = (field, value) else {
      return Ok(());
    };
    let (mut name, mut inside) = (&[][..], &[][..]);
    read(entry, |field, value| {
      match (field, value) {
        (1, Value::Bytes(value)) => name = value,
        (2, Value::Bytes(value)) => inside = value,
        _ => {}
      }
      Ok(())
    })?;
    read(inside, |field, value| match (field, value) {
      (3, Value::Bytes(text)) => each(name, Meta::Text(text)),
      (5, Value::Bytes(inner)) => each(name, Meta::Struct(inner)),
      _ => Ok(()),
    })
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  fn writer() -> Writer {
    Writer::default()
  }

  /// A header that is set, inside of a `HeadersResponse`.
  fn head(name: &str, value: &str) -> Bytes {
    let header = writer()
      .bytes(1, name.as_bytes())
      .bytes(3, value.as_bytes());
    let changes = writer()
      .message(1, &writer().message(1, &header))
      .bytes(2, b"x-old");
    let common = writer().message(1, &writer().message(2, &changes));
    writer().message(1, &common).framed()
  }

  fn piece(text: &str, is_last: bool) -> Bytes {
    let streamed = writer().bytes(1, text.as_bytes());
    let streamed = streamed.number(2, u64::from(is_last));
    let change = writer().message(3, &writer().message(3, &streamed));
    writer().message(3, &writer().message(1, &change)).framed()
  }

  #[test]
  fn servers_come_in_a_header_with_a_new_body() {
    let mut hearing = Hearing::new(false);
    let all = [
      head(PICKED, "10.0.0.1:80, [::1]:81,nobody"),
      piece("ab", false),
      piece("c", true),
    ];
    let all = all.concat();
    // Cut at every place.
    let (last, start) = all.split_last().expect("bytes");
    for byte in start {
      assert_eq!(hearing.hear(&[*byte]), Ok(Verdict::Wait));
    }
    assert_eq!(hearing.hear(&[*last]), Ok(Verdict::Go));
    let wanted = ["10.0.0.1:80", "[::1]:81"].map(|one| one.parse().expect("an address"));
    assert_eq!(hearing.picked(), wanted);
    assert_eq!(hearing.changes.remove, ["x-old"]);
    assert_eq!(hearing.into_body(), "abc");
  }

  #[test]
  fn servers_can_also_come_in_the_metadata() {
    let entry = |name: &str, value: &Writer| {
      writer().message(1, &writer().bytes(1, name.as_bytes()).message(2, value))
    };
    let inner = entry(PICKED, &writer().bytes(3, b"10.0.0.1:80"));
    let outer = entry(NAMESPACE, &writer().message(5, &inner));
    let message = writer().bytes(1, b"").message(8, &outer).framed();
    let mut hearing = Hearing::new(true);
    assert_eq!(hearing.hear(&message), Ok(Verdict::Go));
    assert_eq!(hearing.picked().len(), 1);
  }

  #[test]
  fn a_picker_can_refuse() {
    let refusal = writer()
      .message(1, &writer().number(1, 429))
      .bytes(3, b"busy");
    let message = writer().message(7, &refusal).framed();
    let verdict = Hearing::new(false).hear(&message);
    let body = Bytes::from("busy");
    assert_eq!(verdict, Ok(Verdict::Refuse { status: 429, body }));
  }

  #[test]
  fn broken_messages_are_an_error_and_nothing_worse() {
    let good = head("a", "b");
    for end in 6..good.len() {
      let inside = good.get(5..end).expect("a part");
      let length = u32::try_from(inside.len()).expect("short");
      let cut = [&[0][..], &length.to_be_bytes(), inside].concat();
      assert!(Hearing::new(false).hear(&cut).is_err(), "{end}");
    }
    assert!(Hearing::new(false).hear(&[1, 0, 0, 0, 0]).is_err());
    assert!(Hearing::new(false).hear(&[0, 255, 0, 0, 0]).is_err());
    let endless = [&[0, 0, 0, 0, 12][..], &[0xff; 12]].concat();
    assert!(Hearing::new(false).hear(&endless).is_err());
  }

  #[test]
  fn long_bodies_go_in_pieces() {
    let body = vec![7; LARGEST_PIECE + 1];
    assert_eq!(tell_request_body(&body).len(), 2);
    assert_eq!(tell_request_body(b"").len(), 1);
    assert!(tell_answer_body(b"", false).is_empty());
  }

  #[test]
  fn what_we_say_is_what_the_protocol_wants() {
    let server = "10.0.0.1:80".parse().expect("an address");
    let told = tell_answer([(":status", &b"200"[..])].into_iter(), true, server);
    let told = told.get(5..).expect("a message");
    let mut found = Vec::new();
    read(told, |field, value| {
      found.push(field);
      if let (8, Value::Bytes(metadata)) = (field, value) {
        // `Metadata` has its map where a `Struct` has its own, but with structs as values.
        let (_, entry) = metadata.split_at(2);
        assert!(entry.windows(8).any(|part| part == NAMESPACE.as_bytes()));
        assert!(entry.windows(11).any(|part| part == b"10.0.0.1:80"));
      }
      Ok(())
    })
    .expect("a message");
    assert_eq!(found, [3, 8]);
  }
}
