//! What went wrong: messages of the gateway itself, and why requests failed.

use std::borrow::Cow;
use std::sync::Arc;

use limentin_base::{Level, Listener, Name, Utc};
use limentin_config::{ErrorLog, Field, SECRETS};
use limentin_expression::{Facts, Found};
use serde_json::{Map, Value};

use crate::mask::Mask;
use crate::output::Line;
use crate::writer::Writer;

/// The text of an answer can be the reason, and that can be a whole page.
const LONGEST: usize = 500;

/// All logs for errors of a config.
#[derive(Default)]
pub struct Errors {
  logs: Vec<(ErrorLog, Arc<Writer>)>,
  /// The error output, when no log takes what the gateway says about itself.
  console: Option<Arc<Writer>>,
  masked: Vec<String>,
}

impl Errors {
  pub fn new(logs: Vec<(ErrorLog, Arc<Writer>)>, console: Option<Arc<Writer>>) -> Self {
    Self {
      logs,
      console,
      masked: SECRETS.map(str::to_owned).into(),
    }
  }

  /// Whether no log wants to know about requests.
  pub fn is_empty(&self) -> bool {
    self.logs.is_empty()
  }

  /// Writes about a request that is over, if something about it is worth a message.
  pub fn write(&self, facts: &impl Facts, virtual_server: Option<&Name>) {
    if self.is_empty() {
      return;
    }
    let (level, message) = judge(facts);
    for (log, writer) in &self.logs {
      let is_for = log.virtual_servers.is_empty()
        || virtual_server.is_some_and(|name| log.virtual_servers.contains(name));
      if level < log.level || !is_for {
        continue;
      }
      let when = log.when.as_ref();
      if when.is_some_and(|when| !when.holds(facts, &mut Found::default())) {
        continue;
      }
      let facts = Mask {
        facts,
        names: &self.masked,
        escape: !log.json,
      };
      let about = about(&facts, virtual_server);
      let line = match log.json {
        true => json(level, &message, about),
        false => text(level, &message, &about),
      };
      writer.write(Line {
        text: line,
        level,
        file: None,
      });
    }
  }
}

/// What the gateway says about itself.
impl Listener for Errors {
  fn hear(&self, level: Level, line: &str) {
    if let Some(console) = self.console.as_ref().filter(|_| level >= Level::Notice) {
      console.write(Line {
        text: line.to_owned(),
        level,
        file: None,
      });
    }
    for (log, writer) in &self.logs {
      if level >= log.level && log.virtual_servers.is_empty() {
        let text = match log.json {
          true => json(level, line, Vec::new()),
          false => text(level, line, &[]),
        };
        writer.write(Line {
          text,
          level,
          file: None,
        });
      }
    }
  }
}

/// How bad it is, and what to say about it.
fn judge(facts: &impl Facts) -> (Level, Cow<'static, str>) {
  let status = facts.get(&Field::Status);
  let status = status.and_then(|status| status.parse::<u16>().ok());
  let why = facts.get(&Field::Refusal).filter(|why| !why.is_empty());
  let is_http = facts.get(&Field::Method).is_some();
  let level = match (status, &why) {
    (Some(499), _) => return (Level::Info, "it ended without an answer".into()),
    (Some(500..), Some(_)) | (None, Some(_)) => Level::Error,
    (Some(500..), None) if !is_http => return (Level::Error, "the connection failed".into()),
    (Some(403 | 429), Some(_)) => Level::Warning,
    (Some(400..), Some(_)) => Level::Info,
    // The server answered, or the gateway as the config says.
    _ => return (Level::Debug, "done".into()),
  };
  let why = why.unwrap_or_default();
  let short: String = why.chars().take(LONGEST).collect();
  (level, short.into())
}

fn about(facts: &impl Facts, virtual_server: Option<&Name>) -> Vec<(&'static str, String)> {
  let get = |field: Field| facts.get(&field).filter(|text| !text.is_empty());
  let request = get(Field::Method).map(|method| {
    let target = get(Field::SentTarget).unwrap_or_default();
    let version = get(Field::Version).unwrap_or_default();
    Cow::Owned(format!("{method} {target} HTTP/{version}"))
  });
  let all = [
    ("client", get(Field::Client)),
    (
      "virtual_server",
      virtual_server.map(|name| name.as_str().into()),
    ),
    ("request", request),
    ("host", get(Field::Host)),
    ("status", get(Field::Status)),
    ("server", get(Field::Server)),
    ("id", get(Field::RequestId)),
  ];
  let known = all.into_iter();
  known
    .filter_map(|(name, value)| Some((name, value?.into_owned())))
    .collect()
}

fn text(level: Level, message: &str, about: &[(&'static str, String)]) -> String {
  let mut line = format!("{} [{}] ", Utc::now().stamp(), level.name());
  for letter in message.chars() {
    match letter {
      // A message is one line, whatever is in it.
      _ if letter.is_control() => line.extend(letter.escape_debug()),
      _ => line.push(letter),
    }
  }
  for (name, value) in about {
    line.push_str(", ");
    line.push_str(name);
    line.push_str(": ");
    let is_quoted = matches!(*name, "request" | "host");
    line.push_str(if is_quoted { "\"" } else { "" });
    line.push_str(value);
    line.push_str(if is_quoted { "\"" } else { "" });
  }
  line
}

fn json(level: Level, message: &str, about: Vec<(&'static str, String)>) -> String {
  let mut all = Map::new();
  let mut add = |name: &str, value: Value| drop(all.insert(name.to_owned(), value));
  add("time", Utc::now().stamp().into());
  add("level", level.name().into());
  add("message", message.into());
  for (name, value) in about {
    let number = value.parse::<u16>().ok().filter(|_| name == "status");
    add(name, number.map_or_else(|| value.into(), Value::from));
  }
  Value::Object(all).to_string()
}

#[cfg(test)]
mod tests {
  use super::*;

  struct Known(Option<&'static str>, Option<&'static str>);

  impl Facts for Known {
    fn get(&self, field: &Field) -> Option<Cow<'_, str>> {
      Some(Cow::Borrowed(match field {
        Field::Status => self.0?,
        Field::Refusal => self.1?,
        Field::Method => "GET",
        Field::Version => "1.1",
        Field::SentTarget => "/a?token=x&b=1",
        Field::Host => "a\"\n.com",
        Field::Client => "10.0.0.1",
        _ => return None,
      }))
    }
  }

  #[test]
  fn what_failed_is_worse_than_what_was_refused() {
    let level = |status, why| judge(&Known(status, why)).0;
    assert_eq!(level(Some("502"), Some("no server")), Level::Error);
    assert_eq!(level(Some("429"), Some("too many")), Level::Warning);
    assert_eq!(level(Some("400"), Some("what?")), Level::Info);
    assert_eq!(level(Some("499"), None), Level::Info);
    // The server said so itself, and the gateway did its work.
    assert_eq!(level(Some("500"), None), Level::Debug);
    assert_eq!(level(Some("200"), Some("hello")), Level::Debug);
  }

  #[test]
  fn a_message_is_one_line_without_secrets() {
    let known = Known(Some("502"), Some("a:\nb"));
    let names = SECRETS.map(str::to_owned);
    let facts = Mask {
      facts: &known,
      names: &names,
      escape: true,
    };
    let (level, message) = judge(&known);
    let line = text(level, &message, &about(&facts, None));
    let (time, rest) = line.split_once(' ').expect("a time");
    assert!(time.ends_with('Z'));
    assert_eq!(
      rest,
      r#"[error] a:\nb, client: 10.0.0.1, request: "GET /a?token=***&b=1 HTTP/1.1", host: "a\"\n.com", status: 502"#
    );
    let facts = Mask {
      escape: false,
      ..facts
    };
    let line = json(level, &message, about(&facts, None));
    let line: Value = serde_json::from_str(&line).expect("JSON");
    assert_eq!(
      (&line["message"], &line["status"]),
      (&"a:\nb".into(), &502.into())
    );
    assert_eq!(line["host"], "a\"\n.com");
  }

  #[test]
  fn a_reason_has_an_end() {
    let long: &'static str = Box::leak("ü".repeat(5000).into_boxed_str());
    let (_, message) = judge(&Known(Some("503"), Some(long)));
    assert_eq!(message.chars().count(), LONGEST);
  }
}
