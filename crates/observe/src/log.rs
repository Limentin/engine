use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use limentin_base::{Level, Listener, Name, listen_to_messages, stop_listening};
use limentin_config::{AccessLog, Config, Field, LogFormat, LogTarget, Share, Template, Writing};
use limentin_expression::{Facts, Found};
use serde::ser::{Serialize, SerializeMap, Serializer};
use serde_json::Number;

use crate::errors::Errors;
use crate::mask::Mask;
use crate::output::Line;
use crate::sessions::{Part, Sessions};
use crate::writer::Writer;

/// Of the part of a file's name that a request decides.
const LONGEST_NAME: usize = 100;

/// All logs of a config.
#[derive(Default)]
pub struct Logs {
  logs: Vec<Log>,
  errors: Arc<Errors>,
  writers: HashMap<LogTarget, (Writing, Arc<Writer>)>,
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
  pub fn new(config: &Config, before: Option<&Self>) -> Result<Self, String> {
    let mut logs = Self::default();
    for log in &config.access_logs {
      let writer = logs.writer(&log.to, Some(&log.writing), before)?;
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
    let mut errors = Vec::new();
    for log in &config.error_logs {
      let writer = logs.writer(&log.to, Some(&log.writing), before)?;
      errors.push((log.clone(), writer));
    }
    for filter in &config.filters {
      if let Some(to) = &filter.log {
        let writer = logs.writer(to, None, before)?;
        logs.filters.insert(filter.name.clone(), writer);
      }
    }
    // Somebody has to hear what the gateway says about itself.
    let is_heard = errors.iter().any(|(log, _)| log.virtual_servers.is_empty());
    let console = match is_heard {
      true => None,
      false => Some(logs.writer(&LogTarget::Console, None, before)?),
    };
    logs.errors = Arc::new(Errors::new(errors, console));
    Ok(logs)
  }

  /// From now on, these logs get what the gateway says about itself.
  pub fn listen(&self) {
    listen_to_messages(Arc::clone(&self.errors) as _);
  }

  /// Without `writing`, it is written like other logs with this target, or as usual.
  fn writer(
    &mut self,
    to: &LogTarget,
    writing: Option<&Writing>,
    before: Option<&Self>,
  ) -> Result<Arc<Writer>, String> {
    if let Some((_, writer)) = self.writers.get(to) {
      // The config makes sure that they agree.
      return Ok(Arc::clone(writer));
    }
    let writing = writing.cloned().unwrap_or_default();
    let known = before.and_then(|before| before.writers.get(to));
    let writer = match known.filter(|(before, _)| *before == writing) {
      Some((_, writer)) => Arc::clone(writer),
      None => Arc::new(Writer::open(to, &writing)?),
    };
    let new = (writing, Arc::clone(&writer));
    self.writers.insert(to.clone(), new);
    Ok(writer)
  }

  /// Writes about a request in which a filter found something, if it has a log.
  pub fn found(&self, filter: &Name, line: impl FnOnce() -> String) {
    if let Some(writer) = self.filters.get(filter) {
      writer.write(Line {
        text: line(),
        level: Level::Warning,
        file: None,
      });
    }
  }

  #[must_use]
  pub fn is_empty(&self) -> bool {
    self.logs.is_empty() && self.errors.is_empty()
  }

  /// Writes about a request that is over. `virtual_server` is the one that took it.
  pub fn write(&self, facts: &impl Facts, virtual_server: Option<&Name>) {
    self.errors.write(facts, virtual_server);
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
          log.write(line);
        }
        continue;
      }
      if settings.share < Share::ALL && fastrand::u32(..Share::ALL.0) >= settings.share.0 {
        continue;
      }
      let file = settings.file.as_ref();
      log.writer.write(Line {
        text: line(settings, facts),
        level: settings.severity,
        file: file.map(|file| file_name(file, facts)),
      });
    }
  }

  /// Writes about sessions that are over. To be called every few seconds.
  pub fn look_after(&self) {
    for log in &self.logs {
      if let Some(sessions) = &log.sessions {
        let ended = sessions.ended(Instant::now());
        ended.into_iter().for_each(|line| log.write(line));
      }
    }
  }

  /// Lines that were lost because their target was too slow.
  #[must_use]
  pub fn lost(&self) -> u64 {
    self.writers.values().map(|(_, writer)| writer.lost()).sum()
  }

  /// Writes everything that is still waiting. It takes a moment, so not on a thread that serves.
  pub fn finish(&self) {
    for log in &self.logs {
      if let Some(sessions) = &log.sessions {
        let ended = sessions.end_all();
        ended.into_iter().for_each(|line| log.write(line));
      }
    }
    // What comes now goes to the error output.
    stop_listening(&(Arc::clone(&self.errors) as Arc<dyn Listener>));
    self
      .writers
      .values()
      .for_each(|(_, writer)| writer.finish());
  }
}

impl Log {
  fn write(&self, text: String) {
    self.writer.write(Line {
      text,
      level: self.settings.severity,
      file: None,
    });
  }
}

/// The facts as parts of the name of a file. Clients choose some of them, so they can't have
/// anything in them that leads to another folder.
struct InName<'a, F>(&'a F);

impl<F: Facts> Facts for InName<'_, F> {
  fn get(&self, field: &Field) -> Option<Cow<'_, str>> {
    let value = self.0.get(field).unwrap_or_default();
    let is_good = |letter: char| letter.is_ascii_alphanumeric() || "-_.".contains(letter);
    let letters = value.chars().take(LONGEST_NAME);
    let mut name: String = letters
      .map(|letter| if is_good(letter) { letter } else { '_' })
      .collect();
    if name.is_empty() {
      name.push('-');
    } else if name.starts_with('.') {
      name.replace_range(..1, "_");
    }
    Some(Cow::Owned(name))
  }
}

fn file_name(name: &Template, facts: &impl Facts) -> String {
  name.fill(&InName(facts), &Found::default()).into_owned()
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

  fn config(logs: &str) -> Config {
    let text = format!(
      "[[virtual_servers]]\nname = \"web\"\nlisten = \"127.0.0.1:80\"\n\
       routes = [{{ path = \"/\", pool = \"p\" }}]\n[[pools]]\nname = \"p\"\n\
       servers = [\"127.0.0.1:1\"]\n{logs}\n"
    );
    Config::parse(&text).expect("a config")
  }

  fn settings(log: &str) -> AccessLog {
    let mut config = config(&format!("[[access_logs]]\n{log}"));
    config.access_logs.remove(0)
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
      format!("[[access_logs]]\nfile = {file:?}\nline = \"x\"\n{more}\n")
    };
    let all = [
      log("all", ""),
      log("good", "when = \"status < 400\""),
      log("web", "virtual_servers = \"web\""),
      log("some", "percent = 10"),
      log("sessions", "sessions = { by = \"${client}\" }"),
    ];
    let logs = Logs::new(&config(&all.concat()), None).expect("the logs");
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

  #[test]
  fn a_request_can_choose_its_file_but_not_the_folder() {
    let name = |text: &str| file_name(&Template::parse(text).expect("a template"), &Known);
    assert_eq!(name("/logs/${sent_path}.log"), "/logs/_a__.log");
    assert_eq!(name("/logs/${user}"), "/logs/-");
    struct Bad;
    impl Facts for Bad {
      fn get(&self, _: &Field) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed("../../etc/x"))
      }
    }
    let name = Template::parse("/logs/${host}/a").expect("a template");
    assert_eq!(file_name(&name, &Bad), "/logs/_._.._etc_x/a");
  }

  #[test]
  fn each_error_log_gets_what_it_asked_for() {
    let folder = std::env::temp_dir().join(format!("limentin-errors-{}", std::process::id()));
    std::fs::create_dir_all(&folder).expect("a folder");
    let log = |name: &str, more: &str| {
      let file = folder.join(name);
      format!("[[error_logs]]\nfile = {file:?}\n{more}\n")
    };
    let all = [
      log("usual", ""),
      log("debug", "level = \"debug\""),
      log("web", "level = \"debug\"\nvirtual_servers = \"web\""),
      log("when", "level = \"debug\"\nwhen = \"status < 400\""),
      log("bad", "level = \"error\"\nwrite = \"sync\""),
    ];
    let logs = Logs::new(&config(&all.concat()), None).expect("the logs");
    logs.write(&Known, None);
    logs.write(&Known, Some(&Name::try_from("web").expect("a name")));
    logs.errors.hear(Level::Notice, "a server is up");
    logs.errors.hear(Level::Error, "a file is missing");
    logs.finish();
    let lines = |name: &str| {
      let text = std::fs::read_to_string(folder.join(name)).expect("a file");
      text.lines().count()
    };
    // The reason of `Known` is \"x\" and its status 404, which is `info`.
    assert_eq!((lines("usual"), lines("debug")), (2, 4));
    assert_eq!((lines("web"), lines("when"), lines("bad")), (1, 2, 1));
    let _ = std::fs::remove_dir_all(folder);
  }
}
