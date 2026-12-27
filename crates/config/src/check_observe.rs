use limentin_expression::{Condition, Field, Moment, Template};

use crate::check::{Result, check_name, count, seconds, wrong};
use crate::check_rule::{Names, share};
use crate::file::{self, OneOrMany};
use limentin_base::Name;

use crate::{AccessLog, LogFormat, LogTarget, Sessions, Traces};

pub fn check_access_log(
  number: usize,
  log: file::AccessLog,
  known: &Names,
  virtual_servers: &[Name],
) -> Result<AccessLog> {
  let place = format!("access log {number}");
  let to = match (log.file, log.syslog) {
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
  let when = match &log.when {
    None => None,
    Some(text) => {
      let when =
        Condition::parse(text).or_else(|error| wrong(format!("{place}: when: {error}")))?;
      known.fields(&place, when.fields())?;
      if when.fields().any(is_json) {
        return wrong(format!("{place}: a log can't ask for the body"));
      }
      Some(when)
    }
  };
  let mut servers = Vec::new();
  for name in log
    .virtual_servers
    .map_or(Vec::new(), |names: OneOrMany| names.0)
  {
    let name = check_name("virtual server", &name)?;
    if !virtual_servers.contains(&name) {
      return wrong(format!("{place}: there is no virtual server named {name}"));
    }
    servers.push(name);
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
  Ok(AccessLog {
    to,
    format,
    when,
    share: share(&place, log.percent)?,
    virtual_servers: servers,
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
