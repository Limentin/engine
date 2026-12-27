//! How a script answers: headers as in HTTP, an empty line, and the rest is the body (RFC 3875).

use bytes::{Buf, Bytes, BytesMut};
use http::response::Parts;
use http::{HeaderName, HeaderValue, Response, StatusCode, header};

/// Longer heads are an accident.
const LONGEST: usize = 256 * 1024;

/// Collects the head of an answer.
#[derive(Default)]
pub struct Head {
  came: BytesMut,
  /// Up to where there is no empty line.
  seen: usize,
}

impl Head {
  /// Takes the next piece. When the head is complete, the rest is what came of the body.
  ///
  /// # Errors
  /// Says what is wrong with it.
  pub fn read(&mut self, piece: &Bytes) -> Result<Option<(Parts, Bytes)>, String> {
    self.came.extend_from_slice(piece);
    // The empty line may have begun in the piece before.
    let start = self.seen.saturating_sub(3);
    let Some((end, rest)) = empty_line(&self.came, start) else {
      self.seen = self.came.len();
      if self.seen > LONGEST {
        return Err("the head of the answer is too long".to_owned());
      }
      return Ok(None);
    };
    let head = self.came.split_to(end);
    self.came.advance(rest - end);
    let body = std::mem::take(&mut self.came).freeze();
    Ok(Some((parse(&head)?, body)))
  }

  /// Whether not one byte came.
  pub fn is_empty(&self) -> bool {
    self.came.is_empty()
  }
}

/// Where the last line of the head ends, and where the body begins.
fn empty_line(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
  let tail = bytes.get(start..)?;
  // An answer without any header.
  if start == 0 {
    for empty in [b"\r\n".as_slice(), b"\n"] {
      if tail.starts_with(empty) {
        return Some((0, empty.len()));
      }
    }
  }
  let ends = tail.iter().enumerate().filter(|(_, byte)| **byte == b'\n');
  for (at, _) in ends {
    let after = tail.get(at + 1..)?;
    for empty in [b"\r\n".as_slice(), b"\n"] {
      if after.starts_with(empty) {
        let end = start + at + 1;
        return Some((end, end + empty.len()));
      }
    }
  }
  None
}

fn parse(head: &[u8]) -> Result<Parts, String> {
  let (mut parts, ()) = Response::new(()).into_parts();
  let mut status = None;
  for line in head.split(|byte| *byte == b'\n') {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.is_empty() {
      continue;
    }
    let wrong = || {
      let line = line.get(..80).unwrap_or(line);
      format!(
        "a header of the answer is wrong: {:?}",
        line.escape_ascii().to_string()
      )
    };
    let colon = line
      .iter()
      .position(|byte| *byte == b':')
      .ok_or_else(wrong)?;
    let (name, value) = line.split_at(colon);
    let value = value.get(1..).unwrap_or_default().trim_ascii();
    if name.eq_ignore_ascii_case(b"status") {
      let code = value
        .get(..3)
        .and_then(|code| StatusCode::from_bytes(code).ok());
      let is_final = |code: &StatusCode| !code.is_informational();
      status = Some(code.filter(is_final).ok_or_else(wrong)?);
      continue;
    }
    let name = HeaderName::from_bytes(name).map_err(|_| wrong())?;
    let value = HeaderValue::from_bytes(value).map_err(|_| wrong())?;
    // The connection isn't the script's business.
    if name != header::CONNECTION && name != header::TRANSFER_ENCODING {
      parts.headers.append(name, value);
    }
  }
  parts.status = status.unwrap_or_else(|| {
    if parts.headers.contains_key(header::LOCATION) {
      StatusCode::FOUND
    } else {
      StatusCode::OK
    }
  });
  Ok(parts)
}

#[cfg(test)]
mod tests {
  use super::*;

  fn read(text: &[u8]) -> Result<Option<(Parts, Bytes)>, String> {
    Head::default().read(&Bytes::copy_from_slice(text))
  }

  #[test]
  fn a_head_is_read_no_matter_how_it_is_cut() {
    for text in [
      "Status: 404 Not Found\r\nContent-Type: text/html\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\ngone\n\nfar",
      "Content-Type: text/html\nset-cookie:a=1\nStatus: 404\nSet-Cookie:  b=2 \n\ngone\n\nfar",
    ] {
      for cut in 0..text.len() {
        let (first, second) = text.as_bytes().split_at(cut);
        let mut head = Head::default();
        let found = head.read(&Bytes::copy_from_slice(first)).expect("good");
        let (parts, body) = match found {
          Some((parts, body)) => (parts, [body.as_ref(), second].concat()),
          None => {
            let found = head.read(&Bytes::copy_from_slice(second)).expect("good");
            let (parts, body) = found.expect("the whole head");
            (parts, body.to_vec())
          }
        };
        assert_eq!(parts.status, 404, "{cut}");
        assert_eq!(parts.headers.get_all("set-cookie").iter().count(), 2);
        assert_eq!(body, b"gone\n\nfar", "{cut}");
      }
    }
  }

  #[test]
  fn the_status_has_a_default() {
    let status = |text: &str| {
      let (parts, _) = read(text.as_bytes()).expect("good").expect("whole");
      parts.status.as_u16()
    };
    assert_eq!(status("Content-Type: text/html\r\n\r\n"), 200);
    assert_eq!(status("Location: /next\r\n\r\n"), 302);
    assert_eq!(status("Location: /next\r\nStatus: 201\r\n\r\n"), 201);
    assert_eq!(status("\r\nonly a body"), 200);
    assert_eq!(status("\nonly a body"), 200);
  }

  #[test]
  fn a_script_can_not_break_the_answer() {
    for wrong in [
      "no colon\r\n\r\n",
      "Status: 99\r\n\r\n",
      "Status: 101 Switching\r\n\r\n",
      "Status: many\r\n\r\n",
      "A B: c\r\n\r\n",
      "A: b\0c\r\n\r\n",
    ] {
      assert!(read(wrong.as_bytes()).is_err(), "{wrong:?}");
    }
    let (parts, _) = read(b"Connection: x\r\nTransfer-Encoding: chunked\r\nX: 1\r\n\r\n")
      .expect("good")
      .expect("whole");
    assert_eq!(parts.headers.len(), 1);
    let mut head = Head::default();
    let piece = Bytes::from(vec![b'x'; 65_000]);
    let refused = (0..10).any(|_| head.read(&piece).is_err());
    assert!(refused, "a head without an end");
  }
}
