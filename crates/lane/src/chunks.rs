//! Bodies that come in chunks (RFC 9112, section 7.1), however they are cut on the way.

/// Of a line with the length of a chunk, and of all trailers together, in bytes.
const LONGEST_LINE: usize = 4096;

#[derive(Clone, Copy, Debug)]
enum At {
  /// In the length, after so many digits.
  Length(u8),
  /// In what may follow it, which means nothing to us.
  Extension,
  LengthEnd,
  Data,
  DataEnd,
  DataEndLine,
  /// In the trailers. `true`: at the start of a line.
  Trailers(bool),
  /// In the empty line after them.
  LastLine,
  Over,
}

/// Where we are in a body.
#[derive(Debug)]
pub struct Chunks {
  at: At,
  left: u64,
  seen: usize,
}

impl Chunks {
  pub fn new() -> Self {
    Self {
      at: At::Length(0),
      left: 0,
      seen: 0,
    }
  }

  pub fn is_over(&self) -> bool {
    matches!(self.at, At::Over)
  }

  /// Moves the data in `bytes` to the front and says how much it is. The trailers are left out,
  /// because clients that want them say so, and their requests go the long way.
  pub fn unpack(&mut self, bytes: &mut [u8]) -> Result<usize, &'static str> {
    const WRONG: &str = "its answer has a broken chunk";
    let (mut from, mut data) = (0, 0);
    while let Some(byte) = bytes.get(from).copied() {
      if let At::Data = self.at {
        let there = bytes.len() - from;
        let count = usize::try_from(self.left).map_or(there, |left| left.min(there));
        bytes.copy_within(from..from + count, data);
        from += count;
        data += count;
        self.left -= count as u64;
        if self.left == 0 {
          self.at = At::DataEnd;
        }
        continue;
      }
      from += 1;
      self.seen += 1;
      if self.seen > LONGEST_LINE {
        return Err("its answer has a chunk with a long head");
      }
      self.at = match (self.at, byte) {
        (At::Length(digits), byte) if byte.is_ascii_hexdigit() => {
          if digits == 15 {
            return Err(WRONG);
          }
          let digit = char::from(byte).to_digit(16).unwrap_or(0);
          self.left = self.left * 16 + u64::from(digit);
          At::Length(digits + 1)
        }
        (At::Length(1..), b'\r') | (At::Extension, b'\r') => At::LengthEnd,
        (At::Length(1..), b';' | b' ' | b'\t') => At::Extension,
        (At::Extension, byte) if byte != b'\n' => At::Extension,
        (At::LengthEnd, b'\n') if self.left == 0 => At::Trailers(true),
        (At::LengthEnd, b'\n') => {
          self.seen = 0;
          At::Data
        }
        (At::DataEnd, b'\r') => At::DataEndLine,
        (At::DataEndLine, b'\n') => {
          self.seen = 0;
          At::Length(0)
        }
        (At::Trailers(true), b'\r') => At::LastLine,
        (At::Trailers(_), byte) => At::Trailers(byte == b'\n'),
        (At::LastLine, b'\n') => {
          self.at = At::Over;
          // Nobody asked for more.
          return if from == bytes.len() {
            Ok(data)
          } else {
            Err(WRONG)
          };
        }
        _ => return Err(WRONG),
      };
    }
    Ok(data)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn unpack(text: &str, piece: usize) -> Result<(String, bool), &'static str> {
    let (mut chunks, mut all) = (Chunks::new(), Vec::new());
    for piece in text.as_bytes().chunks(piece) {
      let mut piece = piece.to_vec();
      let length = chunks.unpack(&mut piece)?;
      all.extend_from_slice(&piece[..length]);
    }
    let text = String::from_utf8(all).expect("text");
    Ok((text, chunks.is_over()))
  }

  #[test]
  fn reads_the_same_however_it_is_cut() {
    let text = "5\r\nhello\r\nA;x=\"y\"\r\n, world!!!\r\n0\r\nTrailer: x\r\n\r\n";
    for piece in 1..=text.len() {
      let wanted = Ok(("hello, world!!!".to_owned(), true));
      assert_eq!(unpack(text, piece), wanted, "{piece}");
    }
    assert_eq!(unpack("0\r\n\r\n", 5), Ok((String::new(), true)));
    assert_eq!(unpack("5\r\nhel", 9), Ok(("hel".to_owned(), false)));
  }

  #[test]
  fn refuses_what_others_could_read_differently() {
    for text in [
      "\r\n",
      "g\r\n",
      "-1\r\n",
      "0x5\r\n",
      "5\nhello",
      "5\r\nhelloo\r\n",
      "5\r\nhello\n0",
      "1000000000000000\r\n",
      ";x\r\n",
      "5;x\nhello",
      "0\r\n\r\nmore",
      "0\r\n\rx",
      " 5\r\n",
    ] {
      assert!(unpack(text, 100).is_err(), "{text:?}");
      assert!(
        unpack(text, 1).is_err() || text.ends_with("more"),
        "{text:?}"
      );
    }
    let long = format!("5;{}", "x".repeat(LONGEST_LINE));
    assert!(unpack(&long, 100).is_err());
  }
}
