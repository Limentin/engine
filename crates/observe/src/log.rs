use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use limentin_base::Name;
use limentin_config::{AccessLog, Field, Filter, LogFormat, LogTarget, Share, Template};
use limentin_expression::{Facts, Found};
use serde::ser::{Serialize, SerializeMap, Serializer};
use serde_json::Number;

use crate::mask::Mask;
use crate::sessions::{Part, Sessions};
use crate::writer::Writer;

/// The access logs of a config.
#[derive(Default)]
pub struct Logs {
  logs: Vec<Log>,
  writers: HashMap<LogTarget, Arc<Writer>>,
  /// Of filters for attacks.
  filters: HashMap<Name, Arc<Writer>>,
}

struct Log {
  settings: AccessLog,
  writer: Arc<Writer>,
  sessions: Option<Arc<Sessions>>,
}

impl Logs {
  /// A file that was open before stays open.
  ///
  /// # Errors
  /// When a file can't be opened.
  pub fn new(
    settings: &[AccessLog],
    filters: &[Filter],
    before: Option<&Self>,
  ) -> Result<Self, String> {
    let mut logs = Self::default();
    for log in settings {
      let writer = logs.writer(&log.to, before)?;
      let known = before.and_then(|before| {
        let mut logs = before.logs.iter();
        let same = logs.find(|other| other.settings == *log)?;
        same.sessions.clone()
      });
      let new = || {
        log
          .sessions
          .clone()
          .map(|settings| Arc::new(Sessions::new(settings)))
      };
      logs.logs.push(Log {
        settings: log.clone(),
        writer,
        sessions: known.or_else(new),
      });
    }
    for filter in filters {
      if let Some(to) = &filter.log {
        let writer = logs.writer(to, before)?;
        logs.filters.insert(filter.name.clone(), writer);
      }
    }
    Ok(logs)
  }

  fn writer(&mut self, to: &LogTarget, before: Option<&Self>) -> Result<Arc<Writer>, String> {
    let known = self.writers.get(to);
    let known = known.or_else(|| before?.writers.get(to));
    let writer = match known {
      Some(writer) => Arc::clone(writer),
      None => Arc::new(Writer::open(to)?),
    };
    self.writers.insert(to.clone(), Arc::clone(&writer));
    Ok(writer)
  }

  /// Writes about a request in which a filter found something, if it has a log.
  pub fn found(&self, filter: &Name, line: impl FnOnce() -> String) {
    if let Some(writer) = self.filters.get(filter) {
      writer.write(line());
    }
  }

  #[must_use]
  pub fn is_empty(&self) -> bool {
    self.logs.is_empty()
  }

  /// Writes about a request that is over. `virtual_server` is the one that took it.
  pub fn write(&self, facts: &impl Facts, virtual_server: Option<&Name>) {
    for log in &self.logs {
      let settings = &log.settings;
      let is_for = settings.virtual_servers.is_empty()
        || virtual_server.is_some_and(|name| settings.virtual_servers.contains(name));
      let is_wanted = |when: &limentin_config::Condition| when.holds(facts, &mut Found::default());
      if !is_for || !settings.when.as_ref().is_none_or(is_wanted) {
        continue;
      }
      if let Some(sessions) = &log.sessions {
        if let Some(line) = add_to(sessions, facts) {
          log.writer.write(line);
        }
        continue;
      }
      if settings.share < Share::ALL && fastrand::u32(..Share::ALL.0) >= settings.share.0 {
        continue;
      }
      log.writer.write(line(settings, facts));
    }
  }

  /// Writes about sessions that are over. To be called every few seconds.
  pub fn look_after(&self) {
    for log in &self.logs {
      if let Some(sessions) = &log.sessions {
        let ended = sessions.ended(Instant::now());
        ended.into_iter().for_each(|line| log.writer.write(line));
      }
    }
  }

  /// Lines that were lost because their target was too slow.
  #[must_use]
  pub fn lost(&self) -> u64 {
    self.writers.values().map(|writer| writer.lost()).sum()
  }

  /// Writes everything that is still waiting. It takes a moment, so not on a thread that serves.
  pub fn finish(&self) {
    for log in &self.logs {
      if let Some(sessions) = &log.sessions {
        let ended = sessions.end_all();
        ended.into_iter().for_each(|line| log.writer.write(line));
      }
    }
    self.writers.values().for_each(|writer| writer.finish());
  }
}

fn add_to(sessions: &Sessions, facts: &impl Facts) -> Option<String> {
  let key = sessions
    .settings()
    .by
    .fill(facts, &Found::default())
    .into_owned();
  if key.is_empty() {
    return None;
  }
  let number = |field: Field| {
    facts
      .get(&field)
      .and_then(|value| value.parse::<u64>().ok())
  };
  let part = Part {
    path: facts.get(&Field::SentPath).unwrap_or_default().into_owned(),
    is_error: number(Field::Status).unwrap_or(0) >= 400,
    bytes: number(Field::BytesSent).unwrap_or(0),
  };
  sessions.add(key, part, Instant::now())
}

fn line(settings: &AccessLog, facts: &impl Facts) -> String {
  let mask = |escape| Mask {
    facts,
    names: &settings.mask,
    escape,
  };
  match &settings.format {
    LogFormat::Line(template) => template.fill(&mask(true), &Found::default()).into_owned(),
    LogFormat::Json(fields) => {
      let facts = &mask(false);
      serde_json::to_string(&Object { fields, facts }).unwrap_or_default()
    }
  }
}

/// It goes into the text piece by piece, because there is one for every request.
struct Object<'a, F> {
  fields: &'a [(String, Template)],
  facts: &'a F,
}

impl<F: Facts> Serialize for Object<'_, F> {
  fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    let mut map = serializer.serialize_map(Some(self.fields.len()))?;
    for (name, template) in self.fields {
      map.serialize_key(name)?;
      let Some(field) = template.only_field() else {
        map.serialize_value(&template.fill(self.facts, &Found::default()))?;
        continue;
      };
      let value = self.facts.get(field);
      let number = value.as_deref().filter(|_| field.is_number());
      match number.and_then(|text| serde_json::from_str::<Number>(text).ok()) {
        Some(number) => map.serialize_value(&number)?,
        None => map.serialize_value(&value)?,
      }
    }
    map.end()
  }
}

#[cfg(test)]
mod tests {
  use std::borrow::Cow;

  use limentin_config::Config;

  use super::*;

  struct Known;

  impl Facts for Known {
    fn get(&self, field: &Field) -> Option<Cow<'_, str>> {
      Some(Cow::Borrowed(match field {
        Field::Status => "404",
        Field::Duration => "1.5",
        Field::SentPath => "/a\"\n",
        Field::User => return None,
        _ => "x",
      }))
    }
  }

  fn settings(log: &str) -> AccessLog {
    let text = format!(
      "[[virtual_servers]]\nname = \"web\"\nlisten = \"127.0.0.1:80\"\n\
       routes = [{{ path = \"/\", pool = \"p\" }}]\n[[pools]]\nname = \"p\"\n\
       servers = [\"127.0.0.1:1\"]\n[[access_logs]]\n{log}\n"
    );
    Config::parse(&text)
      .expect("a config")
      .access_logs
      .remove(0)
  }

  #[test]
  fn writes_text_and_json() {
    let text = settings("line = '${client} \"${sent_path}\" ${status}'");
    assert_eq!(line(&text, &Known), r#"x "/a\"\n" 404"#);
    let json = settings(
      "fields = { s = '${status}', ms = '${duration_ms}', p = '${sent_path}', u = '${user}', b = 'a ${status}' }",
    );
    assert_eq!(
      line(&json, &Known),
      r#"{"b":"a 404","ms":1.5,"p":"/a\"\n","s":404,"u":null}"#
    );
  }

  #[test]
  fn writes_only_what_was_asked_for() {
    let folder = std::env::temp_dir().join(format!("limentin-logs-{}", std::process::id()));
    std::fs::create_dir_all(&folder).expect("a folder");
    let log = |name: &str, more: &str| {
      let file = folder.join(name);
      settings(&format!("file = {file:?}\nline = \"x\"\n{more}"))
    };
    let all = [
      log("all", ""),
      log("good", "when = \"status < 400\""),
      log("web", "virtual_servers = \"web\""),
      log("some", "percent = 10"),
      log("sessions", "sessions = { by = \"${client}\" }"),
    ];
    let logs = Logs::new(&all, &[], None).expect("the logs");
    for _ in 0..1000 {
      logs.write(&Known, None);
    }
    logs.finish();
    let lines = |name: &str| {
      let text = std::fs::read_to_string(folder.join(name)).expect("a file");
      text.lines().count()
    };
    assert_eq!((lines("all"), lines("good"), lines("web")), (1000, 0, 0));
    assert!((50..150).contains(&lines("some")));
    assert_eq!(lines("sessions"), 1);
    let _ = std::fs::remove_dir_all(folder);
  }
}
