//! Asks two gateways the same things and says what is different: the one that is there, and the one
//! that shall take its place.

mod ask;
mod differences;
mod known;
mod questions;
mod report;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use http::header::{HOST, HeaderName, HeaderValue};
use tokio::task::JoinSet;

use crate::ask::{Asker, Place};
use crate::differences::{Difference, differences};
use crate::known::Known;
use crate::questions::{Question, read};
use crate::report::report;

/// More would be a test of how much both can bear.
const MOST_AT_ONCE: usize = 256;

/// How to ask.
struct Options {
  at_once: usize,
  /// For requests that don't name one.
  host: Option<HeaderValue>,
  headers: Vec<(HeaderName, HeaderValue)>,
  known: Vec<Known>,
  checks_certificates: bool,
}

/// What came of it.
pub struct Compared {
  pub text: String,
  /// Whether every difference has a reason.
  pub is_explained: bool,
}

/// Asks both, and compares what they answer. The old one is asked twice: what is different between
/// its own answers, such as a time, says nothing about the new one.
///
/// # Errors
/// When an address, an option or a file is wrong.
pub async fn compare(old: &str, new: &str, file: &str, words: &[&str]) -> Result<Compared, String> {
  let options = Options::read(words)?;
  let text = read_file(file)?;
  let mut questions = read(&text).map_err(|error| format!("{file}: {error}"))?;
  let (old, new) = (Place::parse(old)?, Place::parse(new)?);
  let host = options.host.clone();
  let host = host.map_or_else(|| HeaderValue::from_str(&old.authority), Ok);
  let host = host.map_err(|error| error.to_string())?;
  for (question, _) in &mut questions.all {
    if !question.has(&HOST) {
      question.headers.push((HOST, host.clone()));
    }
    question.headers.extend(options.headers.iter().cloned());
  }
  let asked: Arc<[Question]> = questions.all.iter().map(|(one, _)| one.clone()).collect();
  let both = Arc::new((
    Asker::new(old, options.checks_certificates)?,
    Asker::new(new, options.checks_certificates)?,
  ));
  if let Some(question) = asked.first() {
    both.0.reach(question).await?;
    both.1.reach(question).await?;
  }
  let next = Arc::new(AtomicUsize::new(0));
  let silent = Arc::new(AtomicUsize::new(0));
  let mut workers = JoinSet::new();
  for _ in 0..options.at_once.min(asked.len()) {
    let (asked, both, next) = (Arc::clone(&asked), Arc::clone(&both), Arc::clone(&next));
    let silent = Arc::clone(&silent);
    workers.spawn(async move {
      let mut found: Vec<(usize, Vec<Difference>)> = Vec::new();
      while let Some((index, question)) = take(&next, &asked) {
        let first = both.0.ask(question).await;
        let new = both.1.ask(question).await;
        let again = both.0.ask(question).await;
        if first.is_err() && again.is_err() && new.is_err() {
          silent.fetch_add(1, Ordering::Relaxed);
        }
        found.push((index, differences(question, &first, &again, &new)));
      }
      found
    });
  }
  let mut found: Vec<Vec<Difference>> = asked.iter().map(|_| Vec::new()).collect();
  for (index, differences) in workers.join_all().await.into_iter().flatten() {
    if let Some(place) = found.get_mut(index) {
      *place = differences;
    }
  }
  let silent = silent.load(Ordering::Relaxed);
  Ok(report(&questions, &found, silent, &options.known))
}

fn take<'a>(next: &AtomicUsize, all: &'a [Question]) -> Option<(usize, &'a Question)> {
  let index = next.fetch_add(1, Ordering::Relaxed);
  Some((index, all.get(index)?))
}

fn read_file(file: &str) -> Result<String, String> {
  let bytes = std::fs::read(file).map_err(|error| format!("{file}: {error}"))?;
  // Clients can write anything into a log.
  Ok(String::from_utf8_lossy(&bytes).into_owned())
}

impl Options {
  fn read(words: &[&str]) -> Result<Self, String> {
    let mut options = Self {
      at_once: 8,
      host: None,
      headers: Vec::new(),
      known: Vec::new(),
      checks_certificates: true,
    };
    let mut words = words.iter();
    while let Some(word) = words.next() {
      let mut value = || words.next().ok_or_else(|| format!("{word} needs a value"));
      match *word {
        "--at-once" => {
          let number = value()?
            .parse()
            .ok()
            .filter(|number| (1..=MOST_AT_ONCE).contains(number));
          options.at_once = number.ok_or(format!("--at-once is 1 to {MOST_AT_ONCE}"))?;
        }
        "--host" => {
          let host = HeaderValue::from_str(value()?).map_err(|error| format!("--host: {error}"));
          options.host = Some(host?);
        }
        "--header" => {
          let header = questions::header(value()?);
          options
            .headers
            .push(header.ok_or("--header is written as \"Name: value\"")?);
        }
        "--known" => {
          let file = value()?;
          let known = known::read(&read_file(file)?).map_err(|error| format!("{file}: {error}"));
          options.known.extend(known?);
        }
        "--any-certificate" => options.checks_certificates = false,
        other => return Err(format!("compare has no option {other}")),
      }
    }
    Ok(options)
  }
}

#[cfg(test)]
mod tests {
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  use super::*;

  fn say(status: &str, more: &str, body: &str) -> String {
    let length = body.len();
    format!("HTTP/1.1 {status} Any\r\n{more}Content-Length: {length}\r\n\r\n{body}")
  }

  /// Says the same to everybody, but for what `answer` makes of the first line.
  async fn server(answer: fn(&str) -> String) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = format!("http://{}", listener.local_addr().expect("it has one"));
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        tokio::spawn(async move {
          let mut bytes = vec![0; 4096];
          let count = stream.read(&mut bytes).await.expect("a request");
          bytes.truncate(count);
          let text = String::from_utf8(bytes).expect("a text");
          stream
            .write_all(answer(&text).as_bytes())
            .await
            .expect("it listens");
        });
      }
    });
    address
  }

  #[tokio::test]
  async fn both_get_the_same_requests_and_differences_are_told() {
    let old = server(|text| match text.lines().next() {
      Some("GET /gone HTTP/1.1") => say("404", "", "none"),
      _ => say("200", "X-A: 1\r\n", text.lines().nth(1).unwrap_or_default()),
    });
    let new = server(|text| say("200", "X-A: 1\r\n", text.lines().nth(1).unwrap_or_default()));
    let (old, new) = (old.await, new.await);
    let file = std::env::temp_dir().join(format!("limentin-compare-{}", std::process::id()));
    std::fs::write(&file, "GET /a\n\nGET /gone\n\nGET /gone\n").expect("a file");
    let file = file.to_str().expect("a name");
    let compared = compare(&old, &new, file, &[]).await.expect("both answer");
    assert!(!compared.is_explained, "{}", compared.text);
    assert!(
      compared.text.contains("status 404, now 200"),
      "{}",
      compared.text
    );
    let known = format!("{file}.toml");
    let reason =
      "[[known]]\nrequests = '^GET /gone$'\ndifference = 'status 404, now 200'\nwhy = 'x'\n";
    std::fs::write(&known, reason).expect("a file");
    let options = ["--known", &known, "--host", "a.test", "--at-once", "2"];
    let compared = compare(&old, &new, file, &options)
      .await
      .expect("both answer");
    assert!(compared.is_explained, "{}", compared.text);
    for file in [file, &known] {
      std::fs::remove_file(file).expect("it is there");
    }
  }

  #[tokio::test]
  async fn silence_is_never_told_as_an_answer() {
    let file = std::env::temp_dir().join(format!("limentin-silence-{}", std::process::id()));
    std::fs::write(&file, "GET /a\n\nGET /b\n").expect("a file");
    let file = file.to_str().expect("a name");
    let closes = |text: &str| match text.lines().next() {
      Some("GET /a HTTP/1.1") => say("200", "", "a"),
      _ => String::new(),
    };
    let (old, new) = (server(closes).await, server(closes).await);
    let compared = compare(&old, &new, file, &[])
      .await
      .expect("both are there");
    let told = "2 requests: 1 with the same answer, 0 different for a known reason, 0 different\n\
                1 request that neither of them answers";
    assert_eq!(compared.text, told);

    // Bound, so that nobody else gets it, and closed.
    let gone = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let nowhere = format!("http://{}", gone.local_addr().expect("it has one"));
    drop(gone);
    for (old, new) in [(&old, &nowhere), (&nowhere, &new), (&nowhere, &nowhere)] {
      let error = compare(old, new, file, &[])
        .await
        .err()
        .expect("nobody there");
      assert!(error.starts_with(&nowhere), "{error}");
    }
    let secured = old.replace("http:", "https:");
    let error = compare(&secured, &new, file, &[]).await.err();
    assert!(error.expect("no TLS there").starts_with(&secured));
    std::fs::remove_file(file).expect("it is there");
  }

  #[test]
  fn options_are_checked() {
    for words in [
      &["--at-once", "0"][..],
      &["--at-once"],
      &["--header", "x"],
      &["--host", "a\nb"],
      &["--known", "/there/is/no/such/file"],
      &["--else"],
    ] {
      assert!(Options::read(words).is_err(), "{words:?}");
    }
    let options = Options::read(&["--header", "X-A: b", "--any-certificate"]).expect("good ones");
    assert_eq!(options.headers.len(), 1);
    assert!(!options.checks_certificates);
  }
}
