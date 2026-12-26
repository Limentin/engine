//! Requests for a part of something (RFC 9110, section 14).

use std::ops::Range;

use http::{HeaderMap, HeaderValue, StatusCode, header};

use crate::condition::{Verdict, check, is_same_for_range};

/// More of them in one request are an attack, or at least no download.
const MOST_RANGES: usize = 16;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Ranges {
  /// Everything, because nobody asked for a part, or not in a way that counts.
  All,
  /// Status 206. In the order of the request.
  Some(Vec<Range<u64>>),
  /// Status 416: there is nothing at that place.
  Nowhere,
}

/// Which bytes of something with this length a request wants.
#[must_use]
pub fn read_ranges(request: &HeaderMap, length: u64) -> Ranges {
  let mut values = request.get_all(header::RANGE).iter();
  let (Some(value), None) = (values.next(), values.next()) else {
    return Ranges::All;
  };
  let list = value.to_str().ok().and_then(|text| {
    let (unit, list) = text.split_once('=')?;
    unit.trim().eq_ignore_ascii_case("bytes").then_some(list)
  });
  let Some(list) = list else {
    return Ranges::All;
  };
  let mut ranges: Vec<Range<u64>> = Vec::new();
  let (mut count, mut sum) = (0, 0_u64);
  for one in list.split(',').map(str::trim).filter(|one| !one.is_empty()) {
    count += 1;
    let Some(range) = read_range(one, length) else {
      return Ranges::All;
    };
    if range.is_empty() {
      continue;
    }
    sum = sum.saturating_add(range.end - range.start);
    ranges.push(range);
  }
  // Parts that overlap would make the answer larger than the whole.
  if count == 0 || count > MOST_RANGES || (ranges.len() > 1 && sum > length) {
    return Ranges::All;
  }
  if ranges.is_empty() {
    return Ranges::Nowhere;
  }
  Ranges::Some(ranges)
}

/// `None` if it can't be read. Empty if there is nothing.
fn read_range(text: &str, length: u64) -> Option<Range<u64>> {
  let number = |text: &str| {
    let is_number = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    // A number that is too large is behind the end in any case.
    is_number.then(|| text.parse().unwrap_or(u64::MAX))
  };
  let (first, last) = text.split_once('-')?;
  let (first, last) = (first.trim(), last.trim());
  if first.is_empty() {
    let last = number(last)?;
    return Some(length.saturating_sub(last)..length);
  }
  let first = number(first)?;
  let end = if last.is_empty() {
    length
  } else {
    let last = number(last)?;
    if last < first {
      return None;
    }
    last.saturating_add(1).min(length)
  };
  Some(first.min(end)..end)
}

/// The value of `Content-Range` for a part.
#[must_use]
pub fn content_range(range: &Range<u64>, length: u64) -> String {
  format!(
    "bytes {}-{}/{length}",
    range.start,
    range.end.saturating_sub(1)
  )
}

/// Reads `Content-Range`: the part, and the length of the whole.
#[must_use]
pub fn read_content_range(value: &HeaderValue) -> Option<(Range<u64>, u64)> {
  let text = value.to_str().ok()?.strip_prefix("bytes ")?;
  let (range, length) = text.split_once('/')?;
  let (first, last) = range.split_once('-')?;
  let (first, last): (u64, u64) = (first.parse().ok()?, last.parse().ok()?);
  let length: u64 = length.parse().ok()?;
  (first <= last && last < length).then(|| (first..last + 1, length))
}

/// A piece of the body of an answer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Piece {
  /// What stands between two parts.
  Text(String),
  /// These bytes of the whole.
  Part(Range<u64>),
}

/// Headers that say something about a body that isn't there.
const ABOUT_THE_BODY: [http::HeaderName; 4] = [
  header::CONTENT_LENGTH,
  header::CONTENT_TYPE,
  header::CONTENT_ENCODING,
  header::CONTENT_LANGUAGE,
];

fn set(headers: &mut HeaderMap, name: http::HeaderName, value: &str) {
  if let Ok(value) = HeaderValue::from_str(value) {
    headers.insert(name, value);
  }
}

/// Turns the headers of a whole answer with status 200 and this length into those of what the
/// client asked for with `GET` or `HEAD`, and says what its body consists of. `mark` stands between
/// several parts, and must not be in them: a random number.
pub fn fit_to_request(
  request: &HeaderMap,
  answer: &mut HeaderMap,
  length: u64,
  mark: u64,
) -> (StatusCode, Vec<Piece>) {
  match check(request, answer) {
    Verdict::NotModified => {
      for name in ABOUT_THE_BODY {
        answer.remove(name);
      }
      return (StatusCode::NOT_MODIFIED, Vec::new());
    }
    Verdict::Failed => {
      for name in ABOUT_THE_BODY {
        answer.remove(name);
      }
      return (StatusCode::PRECONDITION_FAILED, Vec::new());
    }
    Verdict::Send => {}
  }
  answer.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
  let ranges = if is_same_for_range(request, answer) {
    read_ranges(request, length)
  } else {
    Ranges::All
  };
  match ranges {
    Ranges::All => {
      set(answer, header::CONTENT_LENGTH, &length.to_string());
      (StatusCode::OK, vec![Piece::Part(0..length)])
    }
    Ranges::Nowhere => {
      set(answer, header::CONTENT_RANGE, &format!("bytes */{length}"));
      set(answer, header::CONTENT_LENGTH, "0");
      answer.remove(header::CONTENT_TYPE);
      answer.remove(header::CONTENT_ENCODING);
      (StatusCode::RANGE_NOT_SATISFIABLE, Vec::new())
    }
    Ranges::Some(ranges) => {
      if let [range] = ranges.as_slice() {
        set(answer, header::CONTENT_RANGE, &content_range(range, length));
        let part = range.end - range.start;
        set(answer, header::CONTENT_LENGTH, &part.to_string());
        return (
          StatusCode::PARTIAL_CONTENT,
          vec![Piece::Part(range.clone())],
        );
      }
      let kind = answer.get(header::CONTENT_TYPE);
      let kind = kind.and_then(|kind| kind.to_str().ok());
      let kind = kind.map_or_else(String::new, |kind| format!("Content-Type: {kind}\r\n"));
      let mut pieces = Vec::new();
      for range in ranges {
        let place = content_range(&range, length);
        pieces.push(Piece::Text(format!(
          "\r\n--{mark:016x}\r\n{kind}Content-Range: {place}\r\n\r\n"
        )));
        pieces.push(Piece::Part(range));
      }
      pieces.push(Piece::Text(format!("\r\n--{mark:016x}--\r\n")));
      let lengths = pieces.iter().map(|piece| match piece {
        Piece::Text(text) => u64::try_from(text.len()).unwrap_or(u64::MAX),
        Piece::Part(range) => range.end - range.start,
      });
      let sum: u64 = lengths.sum();
      set(answer, header::CONTENT_LENGTH, &sum.to_string());
      set(
        answer,
        header::CONTENT_TYPE,
        &format!("multipart/byteranges; boundary={mark:016x}"),
      );
      (StatusCode::PARTIAL_CONTENT, pieces)
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn read(value: &str) -> Ranges {
    let value = HeaderValue::from_str(value).expect(value);
    read_ranges(&HeaderMap::from_iter([(header::RANGE, value)]), 100)
  }

  #[test]
  fn reads_the_parts_of_a_file_with_100_bytes() {
    for (text, wanted) in [
      ("bytes=0-0", &[(0, 1)][..]),
      ("bytes=10-19", &[(10, 20)]),
      ("Bytes = 90-", &[(90, 100)]),
      ("bytes=-10", &[(90, 100)]),
      ("bytes=-1000", &[(0, 100)]),
      ("bytes=50-1000", &[(50, 100)]),
      ("bytes=0-1, 5-6,200-", &[(0, 2), (5, 7)]),
      ("bytes=0-99999999999999999999999", &[(0, 100)]),
    ] {
      let wanted = wanted.iter().map(|(start, end)| *start..*end).collect();
      assert_eq!(read(text), Ranges::Some(wanted), "{text}");
    }
    for text in ["bytes=100-", "bytes=-0", "bytes=100-200,300-"] {
      assert_eq!(read(text), Ranges::Nowhere, "{text}");
    }
  }

  #[test]
  fn sends_everything_when_the_parts_make_no_sense() {
    let many = format!("bytes={}", "1-1,".repeat(17));
    for text in [
      "bytes",
      "bytes=",
      "pages=1-2",
      "bytes=5-4",
      "bytes=a-b",
      "bytes=+1-2",
      "bytes=1",
      "bytes=0-,0-",
      &many,
    ] {
      assert_eq!(read(text), Ranges::All, "{text}");
    }
    assert_eq!(read_ranges(&HeaderMap::new(), 100), Ranges::All);
  }

  #[test]
  fn writes_and_reads_the_place_of_a_part() {
    let text = content_range(&(10..20), 100);
    assert_eq!(text, "bytes 10-19/100");
    let read = |text: &str| read_content_range(&HeaderValue::from_str(text).expect(text));
    assert_eq!(read(&text), Some((10..20, 100)));
    for text in [
      "bytes */100",
      "bytes 5-4/9",
      "bytes 0-9/9",
      "bytes 0-9/*",
      "",
    ] {
      assert_eq!(read(text), None, "{text}");
    }
  }

  fn fit(request: &[(&'static str, &'static str)]) -> (StatusCode, HeaderMap, Vec<Piece>) {
    let headers = |list: &[(&'static str, &'static str)]| {
      let list = list.iter();
      let list = list.map(|(name, value)| {
        let name = http::HeaderName::from_static(name);
        (name, HeaderValue::from_static(value))
      });
      list.collect::<HeaderMap>()
    };
    let mut answer = headers(&[("etag", "\"a\""), ("content-type", "text/plain")]);
    let (status, pieces) = fit_to_request(&headers(request), &mut answer, 100, 7);
    (status, answer, pieces)
  }

  #[test]
  fn sends_only_what_the_client_needs() {
    let (status, answer, pieces) = fit(&[]);
    assert_eq!(
      (status, &answer["content-length"]),
      (StatusCode::OK, &HeaderValue::from(100))
    );
    assert_eq!(pieces, [Piece::Part(0..100)]);
    let (status, answer, pieces) = fit(&[("if-none-match", "\"a\"")]);
    assert_eq!(status, StatusCode::NOT_MODIFIED);
    assert!(pieces.is_empty() && !answer.contains_key("content-type"));
    assert!(answer.contains_key("etag"));
    let (status, _, _) = fit(&[("if-match", "\"b\"")]);
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let (status, answer, pieces) = fit(&[("range", "bytes=-10")]);
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(answer["content-range"], "bytes 90-99/100");
    assert_eq!(pieces, [Piece::Part(90..100)]);
    let (status, answer, _) = fit(&[("range", "bytes=100-")]);
    assert_eq!(status, StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(answer["content-range"], "bytes */100");
    let (status, _, _) = fit(&[("range", "bytes=1-2"), ("if-range", "\"b\"")]);
    assert_eq!(status, StatusCode::OK);
  }

  #[test]
  fn several_parts_stand_between_marks() {
    let (status, answer, pieces) = fit(&[("range", "bytes=0-1,5-6")]);
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    let kind = "multipart/byteranges; boundary=0000000000000007";
    assert_eq!(answer["content-type"], kind);
    let mut length = 0;
    let mut text = String::new();
    for piece in pieces {
      match piece {
        Piece::Text(one) => text.push_str(&one),
        Piece::Part(range) => (range.start..range.end).for_each(|_| text.push('.')),
      }
      length = text.len();
    }
    assert_eq!(answer["content-length"], length.to_string().as_str());
    assert_eq!(
      text,
      "\r\n--0000000000000007\r\nContent-Type: text/plain\r\nContent-Range: bytes 0-1/100\r\n\r\n..\
       \r\n--0000000000000007\r\nContent-Type: text/plain\r\nContent-Range: bytes 5-6/100\r\n\r\n..\
       \r\n--0000000000000007--\r\n"
    );
  }
}
