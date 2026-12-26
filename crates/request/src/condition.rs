//! Requests that only want an answer if something changed (RFC 9110, section 13).

use std::time::SystemTime;

use http::{HeaderMap, HeaderName, HeaderValue, header};

/// What the client gets instead of the whole answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
  /// Status 200, or a part.
  Send,
  /// Status 304: the client has it already.
  NotModified,
  /// Status 412: it isn't what the client thinks.
  Failed,
}

fn date(value: &HeaderValue) -> Option<SystemTime> {
  httpdate::parse_http_date(value.to_str().ok()?).ok()
}

/// A header with one date. Two dates are none.
#[must_use]
pub fn read_date(headers: &HeaderMap, name: &HeaderName) -> Option<SystemTime> {
  let mut values = headers.get_all(name).iter();
  match (values.next(), values.next()) {
    (Some(value), None) => date(value),
    _ => None,
  }
}

/// Whether a list of tags has this one. Weakly, `W/"a"` and `"a"` are the same.
fn has_tag(headers: &HeaderMap, name: &HeaderName, tag: Option<&str>, weakly: bool) -> bool {
  let strong = |tag: &str| tag.strip_prefix("W/").unwrap_or(tag).to_owned();
  let lists = headers.get_all(name).iter();
  lists.filter_map(|list| list.to_str().ok()).any(|list| {
    if list.trim() == "*" {
      return true;
    }
    let Some(tag) = tag else {
      return false;
    };
    // A comma can be inside of a tag, so the quotes say where one ends.
    let mut rest = list;
    while let Some(start) = rest.find('"') {
      let is_weak = rest
        .get(..start)
        .is_some_and(|before| before.ends_with("W/"));
      let after = rest.get(start + 1..).unwrap_or_default();
      let Some(end) = after.find('"') else {
        return false;
      };
      let same = strong(tag).trim_matches('"') == after.get(..end).unwrap_or_default();
      if same && (weakly || (!is_weak && !tag.starts_with("W/"))) {
        return true;
      }
      rest = after.get(end + 1..).unwrap_or_default();
    }
    false
  })
}

/// Compares the conditions of a request for `GET` or `HEAD` with the headers of an answer with
/// status 200.
#[must_use]
pub fn check(request: &HeaderMap, answer: &HeaderMap) -> Verdict {
  let tag = answer
    .get(header::ETAG)
    .and_then(|value| value.to_str().ok());
  let modified = read_date(answer, &header::LAST_MODIFIED);
  if request.contains_key(header::IF_MATCH) {
    if !has_tag(request, &header::IF_MATCH, tag, false) {
      return Verdict::Failed;
    }
  } else if let Some(since) = read_date(request, &header::IF_UNMODIFIED_SINCE)
    && modified.is_some_and(|modified| modified > since)
  {
    return Verdict::Failed;
  }
  if request.contains_key(header::IF_NONE_MATCH) {
    if has_tag(request, &header::IF_NONE_MATCH, tag, true) {
      return Verdict::NotModified;
    }
  } else if let Some(since) = read_date(request, &header::IF_MODIFIED_SINCE)
    && modified.is_some_and(|modified| modified <= since)
  {
    return Verdict::NotModified;
  }
  Verdict::Send
}

/// Whether a part may be sent, or the whole because it changed since the client got the other part.
#[must_use]
pub fn is_same_for_range(request: &HeaderMap, answer: &HeaderMap) -> bool {
  let Some(wanted) = request.get(header::IF_RANGE) else {
    return true;
  };
  let Ok(text) = wanted.to_str() else {
    return false;
  };
  if text.contains('"') {
    let tag = answer.get(header::ETAG);
    return !text.starts_with("W/") && tag == Some(wanted);
  }
  let modified = read_date(answer, &header::LAST_MODIFIED);
  modified.is_some() && modified == date(wanted)
}

#[cfg(test)]
mod tests {
  use super::*;

  const OLD: &str = "Sat, 26 Dec 2026 10:00:00 GMT";
  const NEW: &str = "Sat, 26 Dec 2026 11:00:00 GMT";

  fn headers(list: &[(&'static str, &'static str)]) -> HeaderMap {
    let list = list.iter();
    list
      .map(|(name, value)| {
        let name = HeaderName::from_static(name);
        (name, HeaderValue::from_static(value))
      })
      .collect()
  }

  #[test]
  fn compares_tags_and_dates_in_the_order_of_the_standard() {
    let answer = headers(&[("etag", "\"a,b\""), ("last-modified", OLD)]);
    for (request, wanted) in [
      (&[][..], Verdict::Send),
      (
        &[("if-none-match", "\"x\", W/\"a,b\"")],
        Verdict::NotModified,
      ),
      (&[("if-none-match", "*")], Verdict::NotModified),
      (&[("if-none-match", "\"b\"")], Verdict::Send),
      (&[("if-none-match", "\"a,b")], Verdict::Send),
      // The tag counts more than the date.
      (
        &[("if-none-match", "\"x\""), ("if-modified-since", NEW)],
        Verdict::Send,
      ),
      (&[("if-modified-since", OLD)], Verdict::NotModified),
      (&[("if-modified-since", "yesterday")], Verdict::Send),
      (&[("if-match", "\"a,b\"")], Verdict::Send),
      (&[("if-match", "W/\"a,b\"")], Verdict::Failed),
      (&[("if-match", "\"x\"")], Verdict::Failed),
      (&[("if-unmodified-since", OLD)], Verdict::Send),
    ] {
      assert_eq!(check(&headers(request), &answer), wanted, "{request:?}");
    }
    let newer = headers(&[("last-modified", NEW)]);
    let since = headers(&[("if-unmodified-since", OLD)]);
    assert_eq!(check(&since, &newer), Verdict::Failed);
    let since = headers(&[("if-modified-since", OLD)]);
    assert_eq!(check(&since, &newer), Verdict::Send);
  }

  #[test]
  fn a_part_is_only_sent_of_the_same_thing() {
    let answer = headers(&[("etag", "\"a\""), ("last-modified", OLD)]);
    for (value, wanted) in [
      ("\"a\"", true),
      ("\"b\"", false),
      ("W/\"a\"", false),
      (OLD, true),
      (NEW, false),
      ("x", false),
    ] {
      let request = headers(&[("if-range", value)]);
      assert_eq!(is_same_for_range(&request, &answer), wanted, "{value}");
    }
    assert!(is_same_for_range(&HeaderMap::new(), &answer));
  }
}
