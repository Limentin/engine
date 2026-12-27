use std::time::Duration;

use limentin_expression::{Condition, Field, Moment, Template};

use crate::check::{Result, check_name, count, seconds, wrong};
use crate::check_rule::{Names, share};
use crate::file::{self, OneOrMany};
use limentin_base::{Level, Name};

use crate::{AccessLog, ErrorLog, LogFormat, LogTarget, Sessions, Traces, Way, Writing};

/// Lines that may wait. When the disk is slower than the requests, lines are lost, not requests.
const QUEUE: u32 = 10_000;
const MOST_QUEUE: u32 = 1_000_000;
/// Lines are written together, because each write costs more than everything else about a line.
const FLUSH_MS: u32 = 200;
/// Only many lines together get much shorter.
const FLUSH_PACKED_MS: u32 = 5000;
const MOST_FLUSH_MS: u32 = 3_600_000;
const FACILITIES: [&str; 24] = [
  "kern", "user", "mail", "daemon", "auth", "intern", "lpr", "news", "uucp", "clock", "authpriv",
  "ftp", "ntp", "audit", "alert", "cron", "local0", "local1", "local2", "local3", "local4",
  "local5", "local6", "local7",
];

/// The options that both kinds of logs have.
struct Output {
  file: Option<String>,
  syslog: Option<String>,
  facility: String,
  tag: String,
  write: String,
  queue: Option<u32>,
  flush_ms: Option<u32>,
  gzip: Option<u32>,
}

fn check_output(place: &str, output: Output) -> Result<(LogTarget, Writing)> {
  let is_file = output.file.is_some();
  let to = match (output.file, output.syslog) {
    (Some(_), Some(_)) => return wrong(format!("{place}: it goes to a file or to syslog")),
    (Some(file), None) => LogTarget::File(file.into()),
    (None, Some(syslog)) if syslog.starts_with('/') => LogTarget::SyslogSocket(syslog.into()),
    (None, Some(syslog)) => match syslog.parse() {
      Ok(address) => LogTarget::Syslog(address),
      Err(_) => {
        return wrong(format!(
          "{place}: syslog is an address such as 127.0.0.1:514, or a socket such as /dev/log"
        ));
      }
    },
    (None, None) => LogTarget::Console,
  };
  let way = match output.write.as_str() {
    "sync" => {
      let options = [output.queue, output.flush_ms, output.gzip];
      if options.iter().any(Option::is_some) {
        return wrong(format!(
          "{place}: queue, flush_ms and gzip only work with write = \"async\""
        ));
      }
      Way::AtOnce
    }
    "async" => {
      let within = |name: &str, number: u32, most: u32| match number {
        0 => wrong(format!("{place}: {name} must be more than 0")),
        _ if number > most => wrong(format!("{place}: {name} is at most {most}")),
        _ => Ok(number),
      };
      if let Some(level) = output.gzip {
        within("gzip", level, 9)?;
        if !is_file {
          return wrong(format!("{place}: only a file can be packed with gzip"));
        }
      }
      let usual = match output.gzip {
        Some(_) => FLUSH_PACKED_MS,
        None => FLUSH_MS,
      };
      let flush = within("flush_ms", output.flush_ms.unwrap_or(usual), MOST_FLUSH_MS)?;
      let queue = within("queue", output.queue.unwrap_or(QUEUE), MOST_QUEUE)?;
      Way::Thread {
        queue: count(&format!("{place}: queue"), queue)?,
        flush: Duration::from_millis(u64::from(flush)),
        gzip: output.gzip,
      }
    }
    _ => return wrong(format!("{place}: write is \"async\" or \"sync\"")),
  };
  let mut facilities = (0..).zip(FACILITIES);
  let facility = facilities.find(|(_, name)| *name == output.facility);
  let Some((facility, _)) = facility else {
    return wrong(format!(
      "{place}: there is no syslog_facility {:?}. Often it is daemon, or local0 to local7",
      output.facility
    ));
  };
  // Syslog has room for 48 letters, and for 32 in its older form.
  let is_good = |letter: u8| letter.is_ascii_alphanumeric() || b"-_.".contains(&letter);
  let tag = output.tag;
  if tag.is_empty() || tag.len() > 32 || !tag.bytes().all(is_good) {
    return wrong(format!(
      "{place}: syslog_tag has 1 to 32 letters, digits, dots, - and _"
    ));
  }
  let writing = Writing { way, facility, tag };
  Ok((to, writing))
}

fn check_level(place: &str, name: &str, level: &str) -> Result<Level> {
  level.parse().or_else(|()| {
    wrong(format!(
      "{place}: {name} is debug, info, notice, warn, error, crit, alert or emerg"
    ))
  })
}

fn check_when(place: &str, when: Option<&str>, known: &Names) -> Result<Option<Condition>> {
  let Some(text) = when else {
    return Ok(None);
  };
  let when = Condition::parse(text).or_else(|error| wrong(format!("{place}: when: {error}")))?;
  known.fields(place, when.fields())?;
  if when.fields().any(is_json) {
    return wrong(format!("{place}: a log can't ask for the body"));
  }
  Ok(Some(when))
}

fn check_servers(place: &str, names: Option<OneOrMany>, all: &[Name]) -> Result<Vec<Name>> {
  let mut servers = Vec::new();
  for name in names.map_or(Vec::new(), |names| names.0) {
    let name = check_name("virtual server", &name)?;
    if !all.contains(&name) {
      return wrong(format!("{place}: there is no virtual server named {name}"));
    }
    servers.push(name);
  }
  Ok(servers)
}

pub fn check_error_log(
  number: usize,
  log: file::ErrorLog,
  known: &Names,
  virtual_servers: &[Name],
) -> Result<ErrorLog> {
  let place = format!("error log {number}");
  let output = Output {
    file: log.file,
    syslog: log.syslog,
    facility: log.syslog_facility,
    tag: log.syslog_tag,
    write: log.write,
    queue: log.queue,
    flush_ms: log.flush_ms,
    gzip: log.gzip,
  };
  let (to, writing) = check_output(&place, output)?;
  Ok(ErrorLog {
    to,
    writing,
    level: check_level(&place, "level", &log.level)?,
    json: log.json,
    virtual_servers: check_servers(&place, log.virtual_servers, virtual_servers)?,
    when: check_when(&place, log.when.as_deref(), known)?,
  })
}

/// Each target has one writer, so logs that share it can't ask for different ways.
pub fn check_shared(access: &[AccessLog], errors: &[ErrorLog]) -> Result<()> {
  let access = access.iter().map(|log| (&log.to, &log.writing));
  let all: Vec<_> = access
    .chain(errors.iter().map(|log| (&log.to, &log.writing)))
    .collect();
  for (to, writing) in &all {
    let mut others = all.iter();
    if others.any(|(other, how)| other == to && how != writing) {
      let what = match to {
        LogTarget::Console => "the error output".to_owned(),
        LogTarget::File(path) | LogTarget::SyslogSocket(path) => path.display().to_string(),
        LogTarget::Files(name) => name.clone(),
        LogTarget::Syslog(address) => address.to_string(),
      };
      return wrong(format!(
        "logs: several go to {what}, so write, queue, flush_ms, gzip and the options for syslog have \
         to be the same in all of them"
      ));
    }
  }
  Ok(())
}

pub fn check_access_log(
  number: usize,
  log: file::AccessLog,
  known: &Names,
  virtual_servers: &[Name],
) -> Result<AccessLog> {
  let place = format!("access log {number}");
  let template = |text: &str| {
    let template = known.template(&place, text)?;
    if template.uses_found() {
      return wrong(format!(
        "{place}: {text:?} has no condition to find something"
      ));
    }
    if template.fields().any(is_json) {
      return wrong(format!("{place}: a log can't have parts of the body"));
    }
    Ok(template)
  };
  let format = match (log.line, log.fields) {
    (Some(_), Some(_)) => return wrong(format!("{place}: write line or fields, not both")),
    (Some(line), None) => LogFormat::Line(template(&line)?),
    (None, fields) => {
      let fields = fields.map_or_else(usual_fields, |fields| fields.into_iter().collect());
      let field = |(name, text): (String, String)| Ok((name, template(&text)?));
      LogFormat::Json(fields.into_iter().map(field).collect::<Result<_>>()?)
    }
  };
  let output = Output {
    file: log.file,
    syslog: log.syslog,
    facility: log.syslog_facility,
    tag: log.syslog_tag,
    write: log.write,
    queue: log.queue,
    flush_ms: log.flush_ms,
    gzip: log.gzip,
  };
  let (mut to, writing) = check_output(&place, output)?;
  let mut file = None;
  if let LogTarget::File(path) = &to {
    let name = path.to_string_lossy().into_owned();
    if name.contains("${") {
      file = Some(template(&name)?);
      to = LogTarget::Files(name);
    }
  }
  let sessions = match log.sessions {
    None => None,
    Some(sessions) => {
      let by = template(&sessions.by)?;
      if known.moment(by.fields()) != Moment::Request {
        return wrong(format!("{place}: by must be known when the request comes"));
      }
      Some(Sessions {
        by,
        idle: seconds(&format!("{place}: idle_seconds"), sessions.idle_seconds)?,
        entries: count(&format!("{place}: entries"), sessions.entries)?,
      })
    }
  };
  if file.is_some() && sessions.is_some() {
    return wrong(format!(
      "{place}: with sessions, a file has one name for all of them"
    ));
  }
  Ok(AccessLog {
    to,
    file,
    writing,
    severity: check_level(&place, "syslog_severity", &log.syslog_severity)?,
    format,
    when: check_when(&place, log.when.as_deref(), known)?,
    share: share(&place, log.percent)?,
    virtual_servers: check_servers(&place, log.virtual_servers, virtual_servers)?,
    mask: log
      .mask
      .iter()
      .map(|name| name.to_ascii_lowercase())
      .collect(),
    sessions,
  })
}

fn is_json(field: &Field) -> bool {
  matches!(field, Field::Json(_))
}

fn usual_fields() -> Vec<(String, String)> {
  [
    ("time", "${time.stamp}"),
    ("id", "${request_id}"),
    ("client", "${client}"),
    ("user", "${user}"),
    ("method", "${method}"),
    ("host", "${host}"),
    ("path", "${sent_path}"),
    ("query", "${query}"),
    ("version", "${version}"),
    ("status", "${status}"),
    ("bytes", "${bytes_sent}"),
    ("ms", "${duration_ms}"),
    ("server", "${server}"),
    ("server_ms", "${server_ms}"),
    ("why", "${refusal}"),
    ("finished", "${finished}"),
    ("referrer", "${header.referer}"),
    ("agent", "${header.user-agent}"),
  ]
  .map(|(name, text)| (name.to_owned(), text.to_owned()))
  .into()
}

pub fn check_traces(traces: file::Traces, known: &Names) -> Result<Traces> {
  let pool = check_name("pool", &traces.pool)?;
  if !known.pools.contains(&pool) {
    return wrong(format!("traces: there is no pool named {pool}"));
  }
  if Template::parse(&traces.path).is_err() || !traces.path.starts_with('/') {
    return wrong("traces: the path must start with a slash".to_owned());
  }
  Ok(Traces {
    pool,
    path: traces.path,
    share: share("traces", traces.percent)?,
    service: traces.service,
  })
}
