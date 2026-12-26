use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use limentin_base::Utc;
use limentin_config::Sessions as Settings;
use serde_json::json;

/// Puts the requests of a session together until it ends.
pub struct Sessions {
  settings: Settings,
  open: Mutex<HashMap<String, Session>>,
}

struct Session {
  first: String,
  started: Instant,
  last: Instant,
  requests: u64,
  /// Those with status 400 or more.
  errors: u64,
  bytes: u64,
  first_path: String,
  last_path: String,
}

/// One request for its session.
pub struct Part {
  pub path: String,
  pub is_error: bool,
  pub bytes: u64,
}

/// How many sessions are looked at to find an old one.
const LOOK_AT: usize = 16;

impl Sessions {
  pub fn new(settings: Settings) -> Self {
    Self {
      settings,
      open: Mutex::default(),
    }
  }

  pub fn settings(&self) -> &Settings {
    &self.settings
  }

  /// Returns the line of the oldest session if there is no more room.
  pub fn add(&self, key: String, part: Part, now: Instant) -> Option<String> {
    let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
    let mut ended = None;
    if open.len() >= self.settings.entries && !open.contains_key(&key) {
      // The order in the map is random, so these few are too. Looking at all of them would let
      // strangers with new names slow down everybody.
      let oldest = open.iter().take(LOOK_AT);
      let oldest = oldest.min_by_key(|(_, session)| session.last);
      if let Some(oldest) = oldest.map(|(key, _)| key.clone()) {
        ended = open.remove(&oldest).map(|session| session.line(&oldest));
      }
    }
    let session = open.entry(key).or_insert_with(|| Session {
      first: Utc::now().stamp(),
      started: now,
      last: now,
      requests: 0,
      errors: 0,
      bytes: 0,
      first_path: part.path.clone(),
      last_path: String::new(),
    });
    session.last = now;
    session.requests += 1;
    session.errors += u64::from(part.is_error);
    session.bytes += part.bytes;
    session.last_path = part.path;
    ended
  }

  /// The lines of those in which nothing happened for long enough.
  pub fn ended(&self, now: Instant) -> Vec<String> {
    let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
    let is_over =
      |session: &Session| now.saturating_duration_since(session.last) >= self.settings.idle;
    open
      .extract_if(|_, session| is_over(session))
      .map(|(key, session)| session.line(&key))
      .collect()
  }

  pub fn end_all(&self) -> Vec<String> {
    let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
    open
      .drain()
      .map(|(key, session)| session.line(&key))
      .collect()
  }
}

impl Session {
  fn line(&self, key: &str) -> String {
    json!({
      "session": key,
      "start": self.first,
      "seconds": self.last.saturating_duration_since(self.started).as_secs(),
      "requests": self.requests,
      "errors": self.errors,
      "bytes": self.bytes,
      "first_path": self.first_path,
      "last_path": self.last_path,
    })
    .to_string()
  }
}

#[cfg(test)]
mod tests {
  use std::time::Duration;

  use limentin_config::Template;

  use super::*;

  #[test]
  fn one_line_for_each_session() {
    let sessions = Sessions::new(Settings {
      by: Template::parse("${visitor}").expect("a template"),
      idle: Duration::from_secs(60),
      entries: 2,
    });
    let start = Instant::now();
    let add = |key: &str, path: &str, seconds| {
      let part = Part {
        path: path.to_owned(),
        is_error: path == "/bad",
        bytes: 10,
      };
      sessions.add(key.to_owned(), part, start + Duration::from_secs(seconds))
    };
    assert_eq!(add("ann", "/", 0), None);
    assert_eq!(add("ann", "/bad", 30), None);
    assert_eq!(add("bob", "/x", 40), None);
    assert!(sessions.ended(start + Duration::from_secs(80)).is_empty());
    let line = sessions.ended(start + Duration::from_secs(90));
    let line: serde_json::Value = serde_json::from_str(&line[0]).expect("JSON");
    assert_eq!(line["session"], "ann");
    assert_eq!((&line["requests"], &line["errors"]), (&json!(2), &json!(1)));
    assert_eq!((&line["bytes"], &line["seconds"]), (&json!(20), &json!(30)));
    add("eve", "/", 91);
    let bob = add("kim", "/", 92).expect("no more room");
    assert!(bob.contains("\"bob\""));
    assert_eq!(sessions.end_all().len(), 2);
  }
}
