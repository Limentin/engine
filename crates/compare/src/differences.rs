//! What is different between two answers, and what only seems to be.

use bytes::Bytes;
use http::header::HOST;

use crate::ask::Heard;
use crate::questions::Question;

/// About the connection, or set by each gateway itself.
const NOT_COMPARED: [&str; 8] = [
  "age",
  "connection",
  "content-length",
  "date",
  "keep-alive",
  "proxy-connection",
  "server",
  "transfer-encoding",
];
/// They help to keep an answer, and nobody keeps an error for long.
const NOT_FOR_ERRORS: [&str; 3] = ["accept-ranges", "etag", "last-modified"];
/// The order of the words in them means nothing, and neither does how many lines they are in.
const LISTS: [&str; 4] = ["allow", "cache-control", "link", "vary"];
/// Two answers to the same request are never further apart.
const SAME_TIME_SECONDS: u64 = 120;

/// One difference.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Difference {
  /// The same words for the same difference in other answers.
  pub what: String,
  /// Only about this answer.
  pub detail: String,
}

/// What the new gateway says otherwise than the old one, which was asked before and after it.
pub fn differences(
  question: &Question,
  first: &Result<Heard, String>,
  again: &Result<Heard, String>,
  new: &Result<Heard, String>,
) -> Vec<Difference> {
  let only = |what: String, detail: &str| {
    vec![Difference {
      what,
      detail: detail.to_owned(),
    }]
  };
  let (first, again, new) = match (first, again, new) {
    (Ok(first), Ok(again), Ok(new)) => (first, again, new),
    (Ok(old), _, Err(why)) | (_, Ok(old), Err(why)) => {
      return only(format!("status {}, now no answer", old.status), why);
    }
    (Err(why), Err(_), Ok(new)) => {
      return only(format!("no answer, now status {}", new.status), why);
    }
    // Sometimes it answers, or neither of them does.
    _ => return Vec::new(),
  };
  if first.status != new.status {
    if again.status == new.status {
      return Vec::new();
    }
    return only(format!("status {}, now {}", first.status, new.status), "");
  }
  let is_own_page = is_own_page(first);
  let mut all = Vec::new();
  for name in names([first, new]) {
    if (is_own_page && name == "content-type")
      || (first.status >= 400 && NOT_FOR_ERRORS.contains(&name.as_str()))
      || raw(first, &name) == raw(new, &name)
    {
      continue;
    }
    let of = |heard: &Heard| values(question, heard, &name);
    let (before, now) = (of(first), of(new));
    let is_same = match name.as_str() {
      "etag" => is_same_version(&before, &now),
      "expires" if now.is_empty() => has_age(new) && raw(first, AGE) == raw(new, AGE),
      _ => is_same_time(&before, &now),
    };
    if is_same || before == now || of(again) == now {
      continue;
    }
    if before != of(again) && !before.is_empty() && !now.is_empty() {
      // Something new in every answer.
      continue;
    }
    let is_packed = |word: &String| word == "accept-encoding";
    let without: Vec<String> = now
      .iter()
      .filter(|word| !is_packed(word))
      .cloned()
      .collect();
    let what = if name == "vary" && without == before {
      "header vary: now also accept-encoding".to_owned()
    } else {
      format!("header {name}: {}, now {}", show(&before), show(&now))
    };
    all.push(Difference {
      what,
      detail: String::new(),
    });
  }
  if !is_own_page && first.body == again.body {
    all.extend(body(first, new));
  }
  all
}

/// Where an answer says how long it may be kept. When it does, `Expires` doesn't count (RFC 9111).
const AGE: &str = "cache-control";

fn has_age(heard: &Heard) -> bool {
  raw(heard, AGE)
    .iter()
    .any(|value| value.contains("max-age="))
}

/// The versions of files, which both make from the same time and length: `"66e4-a"` and
/// `"66e4.8c41-a"`, where the second one also knows the part of the second.
fn is_same_version(before: &[String], now: &[String]) -> bool {
  let ([before], [now]) = (before, now) else {
    return false;
  };
  let short = now.split_once('.').and_then(|(time, rest)| {
    let (_, length) = rest.split_once('-')?;
    Some(format!("{time}-{length}"))
  });
  short.as_ref() == Some(before)
}

fn raw<'a>(heard: &'a Heard, name: &str) -> Vec<&'a str> {
  let own = heard.headers.iter().filter(|(other, _)| other == name);
  own.map(|(_, value)| value.trim()).collect()
}

/// The names of the headers that are worth a look, each once.
fn names(all: [&Heard; 2]) -> Vec<String> {
  let mut names: Vec<String> = Vec::new();
  for (name, _) in all.into_iter().flat_map(|heard| &heard.headers) {
    if !NOT_COMPARED.contains(&name.as_str()) && !names.contains(name) {
      names.push(name.clone());
    }
  }
  names
}

/// All values of a header, in a form that is the same whenever they mean the same.
fn values(question: &Question, heard: &Heard, name: &str) -> Vec<String> {
  let own = raw(heard, name).into_iter();
  let mut own: Vec<String> = own.map(str::to_owned).collect();
  match name {
    "location" | "content-location" | "refresh" => {
      own
        .iter_mut()
        .for_each(|value| *value = without_own_address(question, heard, value));
    }
    "set-cookie" => {
      own
        .iter_mut()
        .for_each(|value| *value = without_value(value));
      own.sort_unstable();
    }
    _ if LISTS.contains(&name) => {
      let words = own.iter().flat_map(|value| value.split(','));
      own = words.map(|word| word.trim().to_ascii_lowercase()).collect();
      own.sort_unstable();
    }
    _ => {}
  }
  own
}

/// `http://a.test:8080/b` as `/b`, when it leads back to who said it. The two have other ports.
fn without_own_address(question: &Question, heard: &Heard, value: &str) -> String {
  let host = question.header(&HOST);
  let name = host_name(host);
  let Some(rest) = value
    .strip_prefix(heard.scheme)
    .and_then(|rest| rest.strip_prefix("://"))
  else {
    return value.to_owned();
  };
  let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
  let (authority, path) = rest.split_at_checked(end).unwrap_or((rest, ""));
  let is_own = authority.eq_ignore_ascii_case(host)
    || authority.eq_ignore_ascii_case(name)
    || authority.eq_ignore_ascii_case(&format!("{name}:{}", heard.port));
  match (is_own, path) {
    (true, "") => "/".to_owned(),
    (true, path) => path.to_owned(),
    (false, _) => value.to_owned(),
  }
}

/// `a.test:81` without its port.
fn host_name(host: &str) -> &str {
  match host.rsplit_once(':') {
    Some((name, port)) if port.bytes().all(|letter| letter.is_ascii_digit()) => name,
    _ => host,
  }
}

/// A cookie without what is in it, and without the time of its end. Each visitor gets another one.
fn without_value(cookie: &str) -> String {
  let mut parts = cookie.split(';').map(str::trim);
  let name = parts
    .next()
    .and_then(|first| first.split('=').next())
    .unwrap_or_default();
  let mut rest: Vec<String> = parts
    .map(str::to_ascii_lowercase)
    .filter(|part| !part.starts_with("expires="))
    .collect();
  rest.sort_unstable();
  rest.insert(0, format!("{name}=…"));
  rest.join("; ")
}

fn is_same_time(before: &[String], now: &[String]) -> bool {
  let time = |values: &[String]| match values {
    [only] => httpdate::parse_http_date(only).ok(),
    _ => None,
  };
  let (Some(before), Some(now)) = (time(before), time(now)) else {
    return false;
  };
  let apart = now
    .duration_since(before)
    .or_else(|_| before.duration_since(now));
  apart.is_ok_and(|apart| apart.as_secs() <= SAME_TIME_SECONDS)
}

fn show(values: &[String]) -> String {
  match values {
    [] => "nothing".to_owned(),
    values => format!("{:?}", values.join(", ")),
  }
}

/// Whether the page is one that the old server makes by itself, with its own name in it.
fn is_own_page(heard: &Heard) -> bool {
  let body = heard.body.as_deref().unwrap_or_default();
  let ends: [&[u8]; 2] = [b"<hr><center>nginx", b"<hr><center>openresty"];
  let has = |end: &[u8]| body.windows(end.len()).any(|part| part == end);
  heard.status >= 300 && body.len() < 2000 && ends.into_iter().any(has)
}

fn body(first: &Heard, new: &Heard) -> Option<Difference> {
  let is_packed = |heard: &Heard| {
    heard
      .headers
      .iter()
      .any(|(name, _)| name == "content-encoding")
  };
  let (Some(before), Some(now)) = (&first.body, &new.body) else {
    return None;
  };
  // The same text packed by two programs has other bytes.
  if before == now || (is_packed(first) && is_packed(new)) {
    return None;
  }
  let same = before
    .iter()
    .zip(now)
    .take_while(|(one, other)| one == other)
    .count();
  let detail = format!(
    "{} bytes, now {}. From byte {same} on {}, now {}",
    before.len(),
    now.len(),
    piece(before, same),
    piece(now, same)
  );
  Some(Difference {
    what: "body".to_owned(),
    detail,
  })
}

fn piece(body: &Bytes, from: usize) -> String {
  let rest = body.get(from..).unwrap_or_default();
  let piece = rest.get(..60).unwrap_or(rest);
  format!("{:?}", String::from_utf8_lossy(piece))
}

#[cfg(test)]
mod tests {
  use super::*;

  fn heard(status: u16, headers: &[(&str, &str)], body: &str) -> Heard {
    let headers = headers
      .iter()
      .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()));
    Heard {
      status,
      headers: headers.collect(),
      body: Some(Bytes::copy_from_slice(body.as_bytes())),
      scheme: "http",
      port: 81,
    }
  }

  fn between(first: Heard, again: Heard, new: Heard) -> Vec<String> {
    let mut all = crate::questions::read("GET /a\nHost: a.test")
      .expect("a request")
      .all;
    let question = all.remove(0).0;
    let found = differences(&question, &Ok(first), &Ok(again), &Ok(new));
    found.into_iter().map(|one| one.what).collect()
  }

  fn headers(before: &[(&str, &str)], now: &[(&str, &str)]) -> Vec<String> {
    between(
      heard(200, before, ""),
      heard(200, before, ""),
      heard(200, now, ""),
    )
  }

  #[test]
  fn statuses_headers_and_bodies_are_compared() {
    let one = heard(200, &[("x-a", "1")], "abc");
    let is_other = |new: Heard, what: &[&str]| {
      assert_eq!(between(one.clone(), one.clone(), new), what);
    };
    is_other(one.clone(), &[]);
    is_other(heard(404, &[], ""), &["status 200, now 404"]);
    is_other(
      heard(200, &[("x-a", "2")], "abc"),
      &["header x-a: \"1\", now \"2\""],
    );
    is_other(
      heard(200, &[], "abd"),
      &["header x-a: \"1\", now nothing", "body"],
    );
    let more = [("x-a", "1"), ("x-b", "")];
    is_other(heard(200, &more, "abc"), &["header x-b: nothing, now \"\""]);
  }

  #[test]
  fn what_changes_by_itself_says_nothing() {
    let answer = |id: &str| heard(200, &[("x-id", id), ("etag", id)], id);
    assert!(between(answer("1"), answer("2"), answer("3")).is_empty());
    let without = heard(200, &[("etag", "3")], "3");
    assert_eq!(
      between(answer("1"), answer("2"), without),
      ["header x-id: \"1\", now nothing"]
    );
    // An old server that changes right now.
    assert!(
      between(
        heard(200, &[], ""),
        heard(503, &[], ""),
        heard(503, &[], "")
      )
      .is_empty()
    );
  }

  #[test]
  fn two_ways_to_say_the_same_are_no_difference() {
    let same = |name: &str, before: &str, now: &str| {
      assert!(
        headers(&[(name, before)], &[(name, now)]).is_empty(),
        "{before} and {now}"
      );
    };
    same("location", "http://a.test:81/b?c", "/b?c");
    same("location", "http://A.test", "/");
    same("vary", "Accept-Encoding, Cookie", "cookie,accept-encoding");
    same("location", "http://a.test:80/b", "http://a.test:80/b");
    same("etag", "\"6b30706f-a\"", "\"6b30706f.8c415f1-a\"");
    same("etag", "W/\"6b30706f-a\"", "W/\"6b30706f.8c415f1-a\"");
    same("date", "a", "b");
    same("set-cookie", "a=1; Path=/; Expires=x", "a=2; path=/");
    same(
      "expires",
      "Sun, 27 Dec 2026 10:00:00 GMT",
      "Sun, 27 Dec 2026 10:00:30 GMT",
    );
    let other = |name: &str, before: &str, now: &str| {
      assert_eq!(
        headers(&[(name, before)], &[(name, now)]).len(),
        1,
        "{before} and {now}"
      );
    };
    other("location", "http://b.test/b", "/b");
    other("location", "https://a.test/b", "/b");
    other("set-cookie", "a=1; Path=/", "a=1; Path=/; Secure");
    other("set-cookie", "a=1", "b=1");
    other("etag", "\"6b30706f-a\"", "\"6b30706f.8c415f1-b\"");
    other("etag", "\"6b30706f-a\"", "\"6b30706e.8c415f1-a\"");
    other(
      "expires",
      "Sun, 27 Dec 2026 10:00:00 GMT",
      "Sun, 27 Dec 2026 11:00:00 GMT",
    );
  }

  #[test]
  fn some_headers_say_nothing_new() {
    let age = ("cache-control", "max-age=60");
    let end = ("expires", "Sun, 27 Dec 2026 10:00:00 GMT");
    assert!(headers(&[age, end], &[age]).is_empty());
    assert_eq!(headers(&[end], &[]).len(), 1);
    assert_eq!(headers(&[age, end], &[]).len(), 2);
    let more = headers(
      &[("vary", "cookie")],
      &[("vary", "Accept-Encoding, Cookie")],
    );
    assert_eq!(more, ["header vary: now also accept-encoding"]);
    let old = heard(404, &[("etag", "1")], "");
    assert!(between(old.clone(), old, heard(404, &[], "")).is_empty());
  }

  #[test]
  fn pages_with_the_name_of_the_server_are_not_compared() {
    let page = "<html><hr><center>nginx/1.24.0</center></html>";
    let old = heard(404, &[("content-type", "text/html")], page);
    let new = heard(404, &[("content-type", "text/plain")], "nothing here");
    assert!(between(old.clone(), old, new).is_empty());
  }

  #[test]
  fn no_answer_is_a_difference_too() {
    let mut all = crate::questions::read("GET /a").expect("a request").all;
    let question = all.remove(0).0;
    let (yes, no) = (Ok(heard(200, &[], "")), Err("no".to_owned()));
    let what = |first, again, new| {
      let found = differences(&question, first, again, new);
      found.into_iter().map(|one| one.what).collect::<Vec<_>>()
    };
    assert_eq!(what(&yes, &yes, &no), ["status 200, now no answer"]);
    assert_eq!(what(&no, &no, &yes), ["no answer, now status 200"]);
    assert!(what(&no, &no, &no).is_empty() && what(&no, &yes, &yes).is_empty());
  }
}
