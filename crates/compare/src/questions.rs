//! What is asked: the requests of an access log, or some that are written by hand.

use std::collections::HashMap;

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue, REFERER, USER_AGENT};
use http::uri::PathAndQuery;
use http::{HeaderMap, Method};

/// Enough for each kind of request that a site has. More only takes longer.
const MOST: usize = 50_000;

/// One request.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Question {
  pub method: Method,
  pub target: PathAndQuery,
  pub headers: Vec<(HeaderName, HeaderValue)>,
  pub body: Bytes,
}

/// All of a file.
#[derive(Debug, Default)]
pub struct Questions {
  /// Each one once, and how often it is there.
  pub all: Vec<(Question, usize)>,
  /// Lines about requests that could change something on the servers.
  pub others: usize,
  /// Lines without a request, or with one that nobody can send again.
  pub unread: usize,
}

impl Question {
  pub fn has(&self, name: &HeaderName) -> bool {
    self.headers.iter().any(|(other, _)| other == name)
  }

  pub fn header(&self, name: &HeaderName) -> &str {
    let mut headers = self.headers.iter();
    let found = headers.find(|(other, _)| other == name);
    found
      .and_then(|(_, value)| value.to_str().ok())
      .unwrap_or_default()
  }

  pub fn all_headers(&self) -> HeaderMap {
    let mut all = HeaderMap::new();
    for (name, value) in &self.headers {
      all.append(name, value.clone());
    }
    all
  }

  /// As it is written by hand: `GET /a?b`.
  pub fn show(&self) -> String {
    format!("{} {}", self.method, self.target)
  }
}

/// `Name: value`
pub fn header(line: &str) -> Option<(HeaderName, HeaderValue)> {
  let (name, value) = line.split_once(':')?;
  Some((name.trim().parse().ok()?, value.trim().parse().ok()?))
}

/// # Errors
/// When there is no request in it.
pub fn read(text: &str) -> Result<Questions, String> {
  let mut lines = text.lines().map(str::trim);
  let first = lines.find(|line| !line.is_empty() && !line.starts_with('#'));
  let is_by_hand = first.is_some_and(|line| request(line).is_some());
  let mut questions = Questions::default();
  let mut places = HashMap::new();
  let mut add = |question: Question| {
    if let Some((_, count)) = places
      .get(&question)
      .and_then(|at: &usize| questions.all.get_mut(*at))
    {
      *count += 1;
    } else if questions.all.len() < MOST {
      places.insert(question.clone(), questions.all.len());
      questions.all.push((question, 1));
    }
  };
  if is_by_hand {
    let lines: Vec<&str> = text.lines().filter(|line| !line.starts_with('#')).collect();
    for block in lines
      .split(|line| line.trim().is_empty())
      .filter(|block| !block.is_empty())
    {
      add(by_hand(block)?);
    }
  } else {
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
      match from_log(line) {
        Some(question) if [Method::GET, Method::HEAD].contains(&question.method) => add(question),
        Some(_) => questions.others += 1,
        None => questions.unread += 1,
      }
    }
  }
  if questions.all.is_empty() {
    return Err(
      "no request in it. It is an access log with \"GET /path HTTP/1.1\" in its lines, or has \
       requests such as GET /path with an empty line between them"
        .to_owned(),
    );
  }
  Ok(questions)
}

/// `GET /path HTTP/1.1`, or the same without the version.
fn request(line: &str) -> Option<(Method, PathAndQuery)> {
  let mut words = line.split(' ');
  let (method, target) = (words.next()?, words.next()?);
  let is_end = words
    .next()
    .is_none_or(|version| version.starts_with("HTTP/"))
    && words.next().is_none();
  let is_method = !method.is_empty() && method.bytes().all(|letter| letter.is_ascii_uppercase());
  if !is_end || !is_method || !target.starts_with('/') {
    return None;
  }
  Some((method.parse().ok()?, target.parse().ok()?))
}

/// A line of a log, whatever else is in it. If the page before and the program of the client come
/// next, as in the format that all servers know, they are sent too.
fn from_log(line: &str) -> Option<Question> {
  let parts: Vec<&str> = line.split('"').collect();
  let is_whole = |part: &&&str| part.contains(" HTTP/");
  let found = parts.iter().enumerate().filter(|(_, part)| is_whole(part));
  let mut found = found.filter_map(|(at, part)| Some((at, request(part)?)));
  let (at, (method, target)) = found.next()?;
  let mut headers = Vec::new();
  if let Some([referer, " ", agent]) = parts.get(at + 2..at + 5) {
    for (name, value) in [(REFERER, referer), (USER_AGENT, agent)] {
      if let Ok(value) = HeaderValue::from_str(value)
        && !["-", ""].contains(&value.to_str().unwrap_or_default())
      {
        headers.push((name, value));
      }
    }
  }
  Some(Question {
    method,
    target,
    headers,
    body: Bytes::new(),
  })
}

/// The request in the first line, a header in each of the next ones, and maybe `body: …`.
fn by_hand(block: &[&str]) -> Result<Question, String> {
  let mut lines = block.iter().map(|line| line.trim());
  let first = lines.next().unwrap_or_default();
  let (method, target) = request(first).ok_or_else(|| format!("{first:?} is no request"))?;
  let (mut headers, mut body) = (Vec::new(), Bytes::new());
  for line in lines {
    if let Some(text) = line.strip_prefix("body:") {
      body = Bytes::copy_from_slice(text.trim().as_bytes());
      continue;
    }
    headers.push(header(line).ok_or_else(|| format!("{first}: {line:?} is no header"))?);
  }
  Ok(Question {
    method,
    target,
    headers,
    body,
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  fn show(text: &str) -> Vec<(String, usize)> {
    let questions = read(text).expect(text);
    let show = |(one, count): &(Question, usize)| {
      let headers = one
        .headers
        .iter()
        .map(|(name, value)| format!("{name}={}", value.to_str().expect("a text")));
      let headers: Vec<String> = headers.collect();
      (
        format!("{} {} {:?}", one.show(), headers.join(","), one.body),
        *count,
      )
    };
    questions.all.iter().map(show).collect()
  }

  #[test]
  fn requests_are_found_in_the_logs_of_many_servers() {
    let combined = r#"1.2.3.4 - ann [27/Dec/2026:10:00:00 +0000] "GET /a?b=1 HTTP/1.1" 200 12 "https://b.test/" "curl/8 (x)""#;
    let without = r#"1.2.3.4 - - [27/Dec/2026:10:00:00 +0000] "HEAD /c HTTP/2.0" 200 0 "-" "-""#;
    let json = r#"{"time":"10:00","request":"GET /d HTTP/1.1","agent":"curl"}"#;
    let post = r#"1.2.3.4 - - [x] "POST /e HTTP/1.1" 200 0 "-" "-""#;
    let broken = r#"1.2.3.4 - - [x] "\x16\x03\x01" 400 0 "-" "-""#;
    let text = [combined, combined, without, json, post, broken, "nothing"].join("\n");
    assert_eq!(
      show(&text),
      [
        (
          "GET /a?b=1 referer=https://b.test/,user-agent=curl/8 (x) b\"\"".to_owned(),
          2
        ),
        ("HEAD /c  b\"\"".to_owned(), 1),
        ("GET /d  b\"\"".to_owned(), 1),
      ]
    );
    let questions = read(&text).expect("a log");
    assert_eq!((questions.others, questions.unread), (1, 2));
  }

  #[test]
  fn requests_can_be_written_by_hand() {
    let text = "# two\nGET /a\nHost: a.test\nX-B: c: d\n\n\nPOST /b HTTP/1.1\nbody: x=1\n";
    assert_eq!(
      show(text),
      [
        ("GET /a host=a.test,x-b=c: d b\"\"".to_owned(), 1),
        ("POST /b  b\"x=1\"".to_owned(), 1),
      ]
    );
  }

  #[test]
  fn a_file_without_requests_is_refused() {
    for text in [
      "",
      "\n#\n",
      "hello",
      "GET",
      "GET a",
      "get /a",
      "GET /a b",
      "GET /a\nno header",
      "GET /a\n\nhello",
    ] {
      assert!(read(text).is_err(), "{text:?}");
    }
    let long = format!("\"GET /{} HTTP/1.1\"", "a".repeat(100_000));
    assert!(read(&long).is_err(), "longer than an address can be");
  }
}
