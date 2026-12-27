//! `access_log` and `log_format`.

use crate::import::Import;
use crate::logic::Logic;
use crate::out::{Entries, Section, entry};
use crate::read::Directive;
use crate::scope::{Part, Scope, escape, parts, variables};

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

  fn access_log(
    &mut self,
    one: &Directive,
    formats: &[&'a Directive],
    scope: &Scope<'a>,
  ) -> Result<(Entries, Logic), String> {
    let mut entries = Entries::new();
    let target = one.word(0);
    if let Some(syslog) = target.strip_prefix("syslog:server=") {
      let address = syslog.split(',').next().unwrap_or(syslog);
      let address = address.trim_start_matches("udp:");
      entries.push(match address.contains(':') {
        true => entry("syslog", address),
        false => entry("syslog", format!("{address}:514")),
      });
      if syslog.contains(',') {
        self
          .notes
          .different(one, "facility, tag and severity are always the same");
      }
    } else if ["/dev/stdout", "/dev/stderr", "stderr"].contains(&target) {
      // Without a file, lines go to the error output.
    } else if variables(target).is_empty() {
      let file = self.whole_file(target);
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
    } else {
      return Err("a log has one file, whatever a request is about".to_owned());
    }
    let mut when = Logic::Always;
    let mut name = "combined";
    for (at, word) in one.texts().enumerate().skip(1) {
      if let Some(only) = word.strip_prefix("if=") {
        let variable = only.trim_matches(['$', '{', '}']).to_owned();
        when = self.holds(&variable, scope)?;
      } else if at == 1 && !word.contains('=') {
        name = word;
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
       syslog = \"10.0.0.1:514\"",
    )
    .has_not("c-test\"]")
    .says("there is nothing like $pipe here");
    http("server { return 204; }").says("NGINX writes a log of all requests anyway");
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
    all.has("disk = { folder = \"/var/cache/limentin/nginx\", mb = 1 }");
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
