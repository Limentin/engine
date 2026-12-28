//! `access_log`, `log_format` and `error_log`.

use crate::import::Import;
use crate::logic::Logic;
use crate::out::{Entries, Section, entry};
use crate::read::Directive;
use crate::scope::{Part, Scope, escape, parts};

/// What NGINX writes when nobody says anything else.
const COMBINED: &str = "$remote_addr - $remote_user [$time_local] \"$request\" $status \
                        $body_bytes_sent \"$http_referer\" \"$http_user_agent\"";

/// One log, before it is known which servers have it too.
struct Log<'a> {
  entries: Entries,
  when: Logic,
  servers: Vec<String>,
  from: &'a Directive,
}

impl<'a> Import<'a> {
  /// The logs of all virtual servers that have been made.
  pub fn access_logs(&mut self, http: &'a [Directive]) {
    let formats: Vec<&Directive> = http.iter().filter(|one| one.name == "log_format").collect();
    let places = std::mem::take(&mut self.log_places);
    let count = places.len();
    let mut logs: Vec<Log> = Vec::new();
    for (server, scope, unlogged) in places {
      let lines = scope.group(&["access_log"]);
      if lines.is_empty() {
        self.hint(
          "Without `access_log`, NGINX writes a log of all requests anyway. The gateway only does \
           with [[access_logs]].",
        );
      }
      for one in lines {
        if one.word(0) == "off" {
          self.notes.done(one);
          continue;
        }
        match self.access_log(one, &formats, &scope) {
          Ok((entries, when)) => {
            let when = when.and(unlogged.clone().not());
            self.notes.done(one);
            let mut same = logs.iter_mut();
            match same.find(|log| log.entries == entries && log.when == when) {
              Some(log) => log.servers.push(server.clone()),
              None => logs.push(Log {
                entries,
                when,
                servers: vec![server.clone()],
                from: one,
              }),
            }
          }
          Err(why) => self.notes.missing(one, &why),
        }
      }
    }
    for log in logs {
      let mut entries = log.entries;
      if let Some(when) = log.when.when() {
        entries.push(entry("when", when));
      }
      if log.servers.len() < count {
        entries.push(entry("virtual_servers", log.servers));
      }
      let comment = format!("{} {}", log.from.place, log.from.show());
      self
        .logs
        .push(Section::new("[[access_logs]]", comment, entries));
    }
  }

  /// The logs for errors, of the whole gateway and of virtual servers. They come before the access
  /// logs, which take the list of servers with them.
  pub fn error_logs(&mut self, main: &'a [Directive]) {
    let of_all: Vec<&Directive> = main.iter().filter(|one| one.name == "error_log").collect();
    let mut logs: Vec<(Entries, Vec<String>, &Directive)> = Vec::new();
    for one in of_all {
      if let Some(entries) = self.error_log(one) {
        logs.push((entries, Vec::new(), one));
      }
    }
    let is_general = !logs.is_empty();
    let count = self.log_places.len();
    for (server, scope, _) in self.log_places.clone() {
      for one in scope.group(&["error_log"]) {
        let Some(entries) = self.error_log(one) else {
          continue;
        };
        if is_general {
          self.notes.different(
            one,
            "the log for everything has these errors too. In NGINX, only one of them has",
          );
        }
        let mut same = logs.iter_mut();
        match same.find(|(other, ..)| *other == entries) {
          // The one for everything has it already.
          Some((_, servers, _)) if servers.is_empty() => {}
          Some((_, servers, _)) => servers.push(server.clone()),
          None => logs.push((entries, vec![server.clone()], one)),
        }
      }
    }
    self.leave_out_inner(main);
    if is_general {
      self.hint(
        "What the gateway says about itself goes where `error_log` says, and no longer to the \
         journal of systemd. For both, add an empty [[error_logs]].",
      );
    }
    for (mut entries, servers, from) in logs {
      // Without a log for everything, one of all servers also gets what the gateway says itself.
      let is_all = servers.len() == count && !is_general;
      if !servers.is_empty() && !is_all {
        entries.push(entry("virtual_servers", servers));
      }
      let comment = format!("{} {}", from.place, from.show());
      self
        .logs
        .push(Section::new("[[error_logs]]", comment, entries));
    }
  }

  /// Those of locations and streams, which nobody has asked about.
  fn leave_out_inner(&mut self, level: &'a [Directive]) {
    for block in level {
      if ["location", "stream", "if"].contains(&block.name.as_str()) {
        let own = block.inner().iter().filter(|one| one.name == "error_log");
        for one in own.filter(|one| !one.word(0).is_empty()) {
          if !self.notes.has(one) {
            let how = "only a virtual server can have an error log of its own. For a path, write \
                       [[error_logs]] with `when`";
            self.notes.missing(one, how);
          }
        }
      }
      self.leave_out_inner(block.inner());
    }
  }

  fn error_log(&mut self, one: &Directive) -> Option<Entries> {
    if one.word(0) == "/dev/null" {
      // Nobody should read it.
      self.notes.done(one);
      return None;
    }
    if one.word(0).starts_with("memory:") {
      self
        .notes
        .missing(one, "there is no log that is kept in memory only");
      return None;
    }
    let mut entries = match self.log_target(one, None) {
      Ok(entries) => entries,
      Err(why) => {
        self.notes.missing(one, &why);
        return None;
      }
    };
    let mut level = "error";
    for word in one.texts().skip(1) {
      match word {
        "json" => entries.push(entry("json", true)),
        word => level = word,
      }
    }
    entries.push(entry("level", level));
    self.notes.done(one);
    Some(entries)
  }

  /// Where a log goes. Only the name of one for requests can have variables.
  fn log_target(&mut self, one: &Directive, scope: Option<&Scope<'a>>) -> Result<Entries, String> {
    let target = one.word(0);
    let mut entries = Entries::new();
    if let Some(syslog) = target.strip_prefix("syslog:") {
      for option in syslog.split(',') {
        let (name, value) = option.split_once('=').unwrap_or((option, ""));
        match name {
          "server" => {
            let address = value.trim_start_matches("udp:");
            entries.push(match address.strip_prefix("unix:") {
              Some(socket) => entry("syslog", socket),
              None if address.contains(':') => entry("syslog", address),
              None => entry("syslog", format!("{address}:514")),
            });
          }
          "facility" => entries.push(entry("syslog_facility", value)),
          "tag" => entries.push(entry("syslog_tag", value)),
          "severity" if scope.is_some() => entries.push(entry("syslog_severity", value)),
          // The message has no name of a computer in it anyway.
          "nohostname" => {}
          _ => self
            .notes
            .different(one, &format!("there is nothing like {name} here")),
        }
      }
      if !entries.iter().any(|(name, _)| name == "syslog_facility") {
        entries.push(entry("syslog_facility", "local7"));
      }
      if !entries.iter().any(|(name, _)| name == "syslog_tag") {
        entries.push(entry("syslog_tag", "nginx"));
      }
      return Ok(entries);
    }
    if ["/dev/stdout", "/dev/stderr", "stderr"].contains(&target) {
      // Without a file, lines go to the error output.
      return Ok(entries);
    }
    let mut name = String::new();
    for part in parts(target) {
      match (part, scope) {
        (Part::Text(text), _) => name.push_str(&escape(&text)),
        (Part::Variable(variable), Some(scope)) => {
          let meaning = self.meaning(&variable, scope);
          let meaning = meaning.map_err(|_| format!("there is nothing like ${variable} here"))?;
          name.push_str(&meaning.template());
        }
        (Part::Variable(_), None) => {
          return Err("the name of this log can't have variables".to_owned());
        }
      }
    }
    let file = self.whole_file(&name);
    let place = match Self::own_place(&file) {
      Some(place) => {
        let how = format!("it goes to {place}, because NGINX still writes into the old one");
        self.notes.different(one, &how);
        place
      }
      None => {
        self.hint(
          "The service of the packages writes logs into /var/log/limentin only. For another \
           folder, `systemctl edit limentin` needs a line with `ReadWritePaths=`.",
        );
        file
      }
    };
    entries.push(entry("file", place));
    Ok(entries)
  }

  fn access_log(
    &mut self,
    one: &Directive,
    formats: &[&'a Directive],
    scope: &Scope<'a>,
  ) -> Result<(Entries, Logic), String> {
    let mut entries = Entries::new();
    entries.extend(self.log_target(one, Some(scope))?);
    let mut when = Logic::Always;
    let mut name = "combined";
    for (at, word) in one.texts().enumerate().skip(1) {
      if let Some(only) = word.strip_prefix("if=") {
        let variable = only.trim_matches(['$', '{', '}']).to_owned();
        when = self.holds(&variable, scope)?;
      } else if at == 1 && !word.contains('=') {
        name = word;
      } else if word == "gzip" {
        entries.push(entry("gzip", 1_u32));
      } else if let Some(level) = word.strip_prefix("gzip=") {
        let level = level.parse::<u32>().map_err(|_| "what is this gzip?")?;
        entries.push(entry("gzip", level));
      } else if let Some(time) = word.strip_prefix("flush=") {
        let time = crate::words::time(time)?;
        let longest = time.as_millis().clamp(1, 3_600_000);
        entries.push(entry(
          "flush_ms",
          u32::try_from(longest).unwrap_or(u32::MAX),
        ));
      }
    }
    let format = formats
      .iter()
      .find(|format| format.word(0) == name)
      .copied();
    let text = match format {
      Some(format) => {
        let texts = format
          .texts()
          .skip(1)
          .filter(|text| !text.starts_with("escape="));
        texts.collect::<String>()
      }
      None if name == "combined" => COMBINED.to_owned(),
      None => return Err(format!("there is no format {name}")),
    };
    let from = format.unwrap_or(one);
    let mut unknown = Vec::new();
    let mut line = String::new();
    for part in parts(&text) {
      match part {
        Part::Text(text) => line.push_str(&escape(&text)),
        Part::Variable(name) => match self.meaning(&name, scope) {
          Ok(meaning) => line.push_str(&meaning.template()),
          Err(_) => {
            unknown.push(format!("${name}"));
            line.push('-');
          }
        },
      }
    }
    if text.contains("$time_local") {
      self.hint(
        "Times in logs are written as 2026-12-27T10:00:00Z and in UTC, not as in NGINX. A program \
         that reads the logs may need to know that.",
      );
    }
    if text.contains("_time") {
      self.hint("Durations in logs are whole milliseconds. NGINX writes seconds with a point.");
    }
    if !unknown.is_empty() {
      let how = format!("there is nothing like {} here", unknown.join(", "));
      self.notes.different(from, &how);
    }
    if let Some(format) = format {
      self.notes.done(format);
    }
    entries.push(entry("line", line));
    Ok((entries, when))
  }
}

#[cfg(test)]
mod tests {
  use crate::testing::http;

  #[test]
  fn logs_have_the_same_lines_for_the_same_requests() {
    http(
      "log_format main '$remote_addr [$time_iso8601] \"$request\" $status $pipe';
       map $status $worth { ~^[23] 0; default 1; }
       access_log /var/log/a.log main if=$worth;
       server { server_name a.test; location / { return 204; } location = /ping { access_log off; return 200; } }
       server { server_name b.test; access_log syslog:server=10.0.0.1; location / { return 204; } }
       server { server_name c.test; access_log off; location / { return 204; } }",
    )
    .has(
      "[[access_logs]]
       file = \"/var/log/a.log\"
       line = '${client} [${time.stamp}] \"${method} ${sent_target} HTTP/${version}\" ${status} -'
       when = \"table.worth && table.worth != '0' && path != '/ping'\"
       virtual_servers = [\"a-test\"]
       [[access_logs]]
       syslog = \"10.0.0.1:514\"
       syslog_facility = \"local7\"
       syslog_tag = \"nginx\"",
    )
    .has_not("c-test\"]")
    .says("there is nothing like $pipe here");
    http("server { return 204; }").says("NGINX writes a log of all requests anyway");
  }

  #[test]
  fn packed_logs_and_names_with_variables_stay_what_they_are() {
    http(
      "access_log /srv/logs/$host.log combined gzip=5 flush=5m;
       access_log syslog:server=unix:/dev/log,facility=daemon,tag=web,severity=notice;
       server { server_name a.test; return 204; }",
    )
    .has(
      "[[access_logs]]
       file = \"/srv/logs/${host}.log\"
       gzip = 5
       flush_ms = 300000",
    )
    .has(
      "[[access_logs]]
       syslog = \"/dev/log\"
       syslog_facility = \"daemon\"
       syslog_tag = \"web\"
       syslog_severity = \"notice\"",
    );
  }

  #[test]
  fn each_server_keeps_its_own_log_for_errors() {
    let all = crate::testing::whole(
      "error_log /srv/logs/all.log warn;
       http {
         server { server_name a.test; error_log /srv/logs/a.log; return 204; }
         server { server_name b.test; return 204; }
       }",
    );
    all.has("[[error_logs]]\nfile = \"/srv/logs/all.log\"\nlevel = \"warn\"");
    all.has(
      "[[error_logs]]
       file = \"/srv/logs/a.log\"
       level = \"error\"
       virtual_servers = [\"a-test\"]",
    );
    all.says("the log for everything has these errors too");
    http("error_log memory:32m debug; server { return 204; }").says("kept in memory only");
  }

  #[test]
  fn two_programs_never_write_into_the_same_log() {
    let kept = "proxy_cache_path /var/cache/nginx keys_zone=a:1m max_size=1m;";
    let all = http(&format!(
      "{kept} access_log /var/log/nginx/access.log; access_log /var/log/nginx/shop/all.log;
       server {{ location / {{ proxy_pass http://10.0.0.1; proxy_cache a; }} }}"
    ));
    all.has("file = \"/var/log/limentin/access.log\"");
    all.has("file = \"/var/log/limentin/shop-all.log\"");
    all.has("disk = { folder = \"/var/cache/limentin/nginx\", mb = 1, answers = 8000 }");
    all.says("it goes to /var/log/limentin/access.log, because NGINX still writes");
    assert_eq!(all.report.different, 2, "{}", all.report.text);

    let own = http("access_log /srv/logs/a.log; server { return 204; }");
    own
      .has("file = \"/srv/logs/a.log\"")
      .says("ReadWritePaths=");
  }

  #[test]
  fn tells_what_the_user_of_the_gateway_has_to_be_able_to_read() {
    let rights = "as the user `limentin`";
    let certificate = "ssl_certificate /etc/letsencrypt/live/a/fullchain.pem;
      ssl_certificate_key /etc/letsencrypt/live/a/privkey.pem;";
    http(&format!(
      "server {{ listen 443 ssl; {certificate} return 204; }}"
    ))
    .says(rights)
    .says("can't renew a certificate once NGINX is gone");
    http("server { location / { proxy_pass http://unix:/run/a.sock; } }").says(rights);
    let without = http("server { location / { proxy_pass http://10.0.0.1; } }");
    assert!(!without.report.text.contains(rights));
  }
}
