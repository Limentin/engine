//! `upstream` and the servers behind `proxy_pass`, `grpc_pass` and `fastcgi_pass`.

use crate::import::Import;
use crate::out::{Entries, Section, Value, entry, table};
use crate::read::Directive;
use crate::scope::{Scope, variables};
use crate::words::{as_name, seconds, time};

/// What the servers speak.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Talk {
  Http,
  Grpc,
  FastCgi,
  /// Whatever clients of a stream speak.
  Bytes,
}

/// Which servers a place needs, and how it asks them.
pub struct Wanted {
  /// The name of an `upstream`, or an address.
  pub target: String,
  pub tls: bool,
  pub talk: Talk,
  /// What else the pool has.
  pub more: Entries,
}

impl Talk {
  /// How the names of the directives begin that say more about it.
  pub fn prefix(&self) -> &'static str {
    match self {
      Self::Http | Self::Bytes => "proxy",
      Self::Grpc => "grpc",
      Self::FastCgi => "fastcgi",
    }
  }
}

impl<'a> Import<'a> {
  /// The name of the pool for these servers, which is made if there is none like it yet.
  ///
  /// # Errors
  /// Says why no pool can do it.
  pub fn pool(
    &mut self,
    wanted: Wanted,
    from: &Directive,
    scope: &Scope<'a>,
  ) -> Result<String, String> {
    if !variables(&wanted.target).is_empty() {
      return Err("the gateway only goes to servers that its config names".to_owned());
    }
    let upstream = self.upstreams.get(wanted.target.as_str()).copied();
    let mut entries = match upstream {
      Some(upstream) => self.upstream(upstream, &wanted, scope),
      None => {
        let port = if wanted.tls { 443 } else { 80 };
        vec![entry("servers", vec![address(&wanted.target, port)])]
      }
    };
    let has_many = |entries: &Entries| {
      let mut entries = entries.iter();
      entries
        .any(|(key, value)| key == "servers" && matches!(value, Value::List(all) if all.len() > 1))
    };
    let retry = self.retry(wanted.talk.prefix(), scope, has_many(&entries));
    entries.extend(retry);
    if wanted.talk == Talk::Grpc {
      entries.push(entry("http2", true));
    }
    if wanted.tls {
      let tls = self.server_tls(wanted.talk.prefix(), scope)?;
      entries.push(entry("tls", table(tls)));
    }
    entries.extend(wanted.more);
    entries.extend(self.connect_timeout(wanted.talk.prefix(), scope));
    let key = format!("pool {entries:?}");
    if let Some(name) = self.made.get(&key) {
      return Ok(name.clone());
    }
    let wish = match wanted.target.strip_prefix("unix:") {
      Some(path) => {
        let file = path
          .rsplit('/')
          .find(|step| !step.is_empty())
          .unwrap_or("socket");
        as_name(file.strip_suffix(".sock").unwrap_or(file))
      }
      None => as_name(&wanted.target),
    };
    let is_socket =
      |server: &Value| matches!(server, Value::Text(text) if text.starts_with("unix:"));
    let has_socket = entries.iter().any(|(key, value)| {
      key == "servers" && matches!(value, Value::List(servers) if servers.iter().any(is_socket))
    });
    if has_socket {
      self.hint_at_rights();
    }
    let name = self.names.new_name("pool", &wish);
    let place = upstream.unwrap_or(from);
    let mut section = Section::new(
      "[[pools]]",
      format!("{} {}", place.place, place.show()),
      vec![entry("name", name.as_str())],
    );
    section.entries.extend(entries);
    self.pools.push(section);
    self.made.insert(key, name.clone());
    Ok(name)
  }

  fn upstream(&mut self, upstream: &Directive, wanted: &Wanted, scope: &Scope<'a>) -> Entries {
    self.notes.done(upstream);
    let mut servers = Vec::new();
    let (mut entries, mut failures, mut pauses) = (Entries::new(), Vec::new(), Vec::new());
    let mut slow_start = 0;
    for one in upstream.inner() {
      match one.name.as_str() {
        "server" => {
          self.notes.done(one);
          let mut server = vec![entry("address", address(one.word(0), 80))];
          for word in one.texts().skip(1) {
            let (key, value) = word.split_once('=').unwrap_or((word, ""));
            let number = || {
              value
                .parse::<u32>()
                .map_err(|_| format!("{word} has no number"))
            };
            let result = match key {
              "weight" => number().map(|weight| server.push(entry("weight", weight.min(256)))),
              "max_conns" => number().map(|most| {
                if most > 0 {
                  server.push(entry("connections", most));
                }
              }),
              "max_fails" => number().map(|most| failures.push(most)),
              "fail_timeout" => time(value).map(|time| pauses.push(seconds(time))),
              "slow_start" => time(value).map(|time| slow_start = seconds(time)),
              "backup" => {
                server.push(entry("group", 1_u32));
                Ok(())
              }
              "down" => {
                server.push(entry("state", "offline"));
                Ok(())
              }
              "drain" => {
                server.push(entry("state", "drain"));
                Ok(())
              }
              "resolve" => Ok(()),
              _ => Err(format!("{key} has no counterpart")),
            };
            if let Err(why) = result {
              self.notes.different(one, &why);
            }
          }
          servers.push(match server.as_slice() {
            [(_, only)] => only.clone(),
            _ => table(server),
          });
        }
        "least_conn" => {
          entries.push(entry("balance", "least-connections"));
          self.notes.done(one);
        }
        "least_time" => {
          entries.push(entry("balance", "least-time"));
          self.notes.done(one);
        }
        "random" => {
          entries.push(entry("balance", "random"));
          self.notes.done(one);
        }
        "ip_hash" => {
          entries.extend([entry("balance", "hash"), entry("hash", "client")]);
          let how = "the whole address counts here, and not only the first three numbers of it";
          self.notes.different(one, how);
        }
        "hash" => match hash_key(one.word(0)) {
          Some(key) => {
            entries.extend([entry("balance", "hash"), entry("hash", key.as_str())]);
            self.notes.done(one);
          }
          None if variables(one.word(0)).is_empty() => {
            let why = "a hash without a variable always leads to the same server";
            self.notes.missing(one, why);
          }
          None => match self.template(one.word(0), scope) {
            Ok(text) => {
              entries.extend([entry("balance", "hash"), entry("hash", text)]);
              self.notes.done(one);
            }
            Err(why) => self.notes.missing(one, &why),
          },
        },
        "keepalive_timeout" if wanted.talk != Talk::FastCgi => match time(one.word(0)) {
          Ok(idle) if !idle.is_zero() => {
            let keep = vec![entry("idle_seconds", seconds(idle))];
            entries.push(entry("keep", table(keep)));
            self.notes.done(one);
          }
          _ => {}
        },
        "sticky" => self.sticky(one, &mut entries),
        "queue" => {
          let mut queue = vec![entry("length", one.word(0).parse::<u32>().unwrap_or(100))];
          if let Some(Ok(wait)) = one.word(1).strip_prefix("timeout=").map(time) {
            queue.push(entry("timeout_seconds", seconds(wait)));
          }
          entries.push(entry("queue", table(queue)));
          self.notes.done(one);
        }
        _ => {}
      }
    }
    if servers.len() > 2 && wanted.talk != Talk::Bytes {
      self.hint(
        "When a server doesn't answer, a pool asks one other, and NGINX all of them one after the \
         other. `retry = { attempts = … }` in a pool changes this.",
      );
    }
    entries.insert(0, entry("servers", Value::List(servers)));
    let mut passive = Entries::new();
    if let Some(most) = failures.iter().max() {
      passive.push(entry("failures", *most));
    }
    if let Some(longest) = pauses.iter().max() {
      passive.push(entry("pause_seconds", *longest));
    }
    if !passive.is_empty() {
      entries.push(entry("passive", table(passive)));
    }
    if slow_start > 0 {
      entries.push(entry("slow_start_seconds", slow_start));
    }
    entries
  }

  fn sticky(&mut self, one: &Directive, entries: &mut Entries) {
    if one.word(0) != "cookie" {
      let why = "a pool can remember clients by its own cookie, by the address, or by a header or \
                 a cookie that the client sends";
      self.notes.missing(one, why);
      return;
    }
    let mut sticky = vec![entry("by", "own-cookie"), entry("cookie", one.word(1))];
    for word in one.texts().skip(2) {
      match word.split_once('=') {
        Some(("expires", value)) => {
          if let Ok(value) = time(value) {
            sticky.push(entry("seconds", seconds(value)));
          }
        }
        // It always has the last two, and the path `/`.
        Some(("path", "/")) | None => {}
        Some(("samesite", _)) => {}
        Some((key, _)) => self
          .notes
          .different(one, &format!("the cookie has no {key}")),
      }
    }
    entries.push(entry("sticky", table(sticky)));
    self.notes.done(one);
  }

  /// `proxy_next_upstream` and what belongs to it.
  fn retry(&mut self, prefix: &str, scope: &Scope<'a>, has_many: bool) -> Option<(String, Value)> {
    let words = scope.last(&format!("{prefix}_next_upstream"));
    let tries = scope.last(&format!("{prefix}_next_upstream_tries"));
    let within = scope.last(&format!("{prefix}_next_upstream_timeout"));
    let mut retry = Entries::new();
    if let Some(words) = words {
      let mut statuses: Vec<u16> = Vec::new();
      for word in words.texts() {
        match word {
          "off" => retry.push(entry("attempts", 1_u32)),
          "non_idempotent" => retry.push(entry("again", true)),
          "error" | "timeout" | "invalid_header" => {}
          _ => match word
            .strip_prefix("http_")
            .and_then(|code| code.parse().ok())
          {
            Some(code) => statuses.push(code),
            None => self
              .notes
              .different(words, &format!("nothing here does the same as {word}")),
          },
        }
      }
      if !statuses.is_empty() {
        retry.push(entry("statuses", statuses));
      }
      self.notes.done(words);
    }
    if let Some(tries) = tries {
      if let Ok(tries @ 1..) = tries.word(0).parse::<u32>()
        && retry.iter().all(|(key, _)| key != "attempts")
      {
        retry.push(entry("attempts", tries.min(10)));
      }
      self.notes.done(tries);
    }
    if let Some(within) = within {
      match time(within.word(0)) {
        Ok(time) if !time.is_zero() => retry.push(entry("within_seconds", seconds(time))),
        _ => {}
      }
      self.notes.done(within);
    }
    (has_many && !retry.is_empty()).then(|| entry("retry", table(retry)))
  }

  /// How a pool speaks TLS.
  fn server_tls(&mut self, prefix: &str, scope: &Scope<'a>) -> Result<Entries, String> {
    let get = |name: &str| scope.last(&format!("{prefix}_ssl_{name}"));
    let mut tls = Entries::new();
    let is_checked = get("verify").is_some_and(|one| one.word(0) == "on");
    if !is_checked {
      tls.push(entry("verify", false));
      self.hint(
        "Like NGINX, a pool with `verify = false` takes any certificate from its servers, so \
         nobody notices when somebody else answers. Without this word the gateway checks them, and \
         `authorities` names a file for certificates of your own.",
      );
    } else if let Some(file) = get("trusted_certificate") {
      tls.push(entry("authorities", self.conf_file(file.word(0))));
      self.notes.done(file);
    }
    if let Some(name) = get("name") {
      // Without a variable in it, a template is a plain text.
      let value = self.template(name.word(0), scope)?;
      match value.contains("${") {
        true => self.notes.missing(
          name,
          "a pool has one name for the certificates of its servers",
        ),
        false => {
          tls.push(entry("name", value));
          self.notes.done(name);
        }
      }
    }
    if let (Some(certificate), Some(key)) = (get("certificate"), get("certificate_key")) {
      tls.push(entry("certificate", self.conf_file(certificate.word(0))));
      tls.push(entry("key", self.conf_file(key.word(0))));
      self.notes.done_all([certificate, key]);
    }
    if let Some(versions) = get("protocols") {
      match oldest_tls(versions) {
        "1.3" => tls.push(entry("min_version", "1.3")),
        _ if versions.texts().any(is_old_tls) => self.notes.different(versions, OLD_TLS),
        _ => {}
      }
      self.notes.done(versions);
    }
    let rest = ["verify", "server_name", "trusted_certificate"];
    self
      .notes
      .done_all(rest.iter().filter_map(|name| get(name)));
    Ok(tls)
  }

  fn connect_timeout(&mut self, prefix: &str, scope: &Scope<'a>) -> Option<(String, Value)> {
    let one = scope.last(&format!("{prefix}_connect_timeout"))?;
    match time(one.word(0)) {
      Ok(time) => {
        self.notes.done(one);
        Some(entry("connect_timeout_seconds", seconds(time)))
      }
      Err(why) => {
        self.notes.missing(one, &why);
        None
      }
    }
  }
}

pub const OLD_TLS: &str = "TLS before 1.2 is broken, and the gateway doesn't have it";

pub fn is_old_tls(version: &str) -> bool {
  matches!(version, "SSLv2" | "SSLv3" | "TLSv1" | "TLSv1.1")
}

pub fn oldest_tls(versions: &Directive) -> &'static str {
  match versions.texts().any(|version| version != "TLSv1.3") {
    true => "1.2",
    false => "1.3",
  }
}

/// `localhost` and `unix:/run/app.sock:` as our config writes them.
pub fn address(text: &str, port: u16) -> String {
  if let Some(path) = text.strip_prefix("unix:") {
    return format!("unix:{}", path.trim_end_matches(':'));
  }
  let after_brackets = text.rsplit(']').next().unwrap_or(text);
  match after_brackets.contains(':') {
    true => text.to_owned(),
    false => format!("{text}:{port}"),
  }
}

fn hash_key(text: &str) -> Option<String> {
  let [name] = variables(text).try_into().ok()?;
  if text
    .trim_start_matches("${")
    .trim_start_matches('$')
    .trim_end_matches('}')
    != name
  {
    return None;
  }
  match name.as_str() {
    "remote_addr" | "binary_remote_addr" => Some("client".to_owned()),
    "uri" | "document_uri" => Some("path".to_owned()),
    _ => {
      let header = name.strip_prefix("http_");
      let header = header.map(|name| format!("header:{}", name.replace('_', "-")));
      header.or_else(|| Some(format!("cookie:{}", name.strip_prefix("cookie_")?)))
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::testing::http;

  #[test]
  fn addresses_get_a_port() {
    assert_eq!(address("a.test", 80), "a.test:80");
    assert_eq!(address("a.test:81", 80), "a.test:81");
    assert_eq!(address("[::1]", 80), "[::1]:80");
    assert_eq!(address("[::1]:81", 80), "[::1]:81");
    assert_eq!(address("unix:/run/a.sock:", 80), "unix:/run/a.sock");
  }

  #[test]
  fn servers_are_chosen_by_what_ours_knows() {
    assert_eq!(hash_key("$remote_addr").as_deref(), Some("client"));
    assert_eq!(hash_key("${http_x_user}").as_deref(), Some("header:x-user"));
    assert_eq!(hash_key("$cookie_a").as_deref(), Some("cookie:a"));
    assert_eq!(hash_key("$scheme$uri"), None);
    assert_eq!(hash_key("$scheme"), None);
  }

  #[test]
  fn an_upstream_becomes_a_pool() {
    http(
      "upstream a {
         least_conn; keepalive 32; server 10.0.0.1:8080 weight=5; server 10.0.0.3 backup;
         server 10.0.0.4 down; server 10.0.0.5 max_fails=2 fail_timeout=30s max_conns=10;
       }
       upstream b { sticky cookie srv expires=1h; server unix:/run/b.sock; server b.lan:81 resolve; }
       upstream unused { server 10.0.0.9; }
       server {
         location /a { proxy_next_upstream error http_502 non_idempotent; proxy_next_upstream_tries 2; proxy_pass http://a; }
         location /b { proxy_connect_timeout 3s; proxy_pass http://b; }
       }",
    )
    .has(
      "servers = [
         { address = \"10.0.0.1:8080\", weight = 5 },
         { address = \"10.0.0.3:80\", group = 1 },
         { address = \"10.0.0.4:80\", state = \"offline\" },
         { address = \"10.0.0.5:80\", connections = 10 },
       ]
       balance = \"least-connections\"
       passive = { failures = 2, pause_seconds = 30 }
       retry = { again = true, statuses = [502], attempts = 2 }",
    )
    .has(
      "servers = [\"unix:/run/b.sock\", \"b.lan:81\"]
       sticky = { by = \"own-cookie\", cookie = \"srv\", seconds = 3600 }",
    )
    .has("connect_timeout_seconds = 3")
    .has_not("10.0.0.9")
    .is_all();
  }

  #[test]
  fn a_hash_can_be_made_of_several_variables() {
    http(
      "upstream a { hash $scheme$host$request_uri consistent; server 10.0.0.1; keepalive_timeout 50s; }
       server { location / { proxy_pass http://a; } }",
    )
    .has("hash = \"${scheme}${host}${sent_target}\"\nkeep = { idle_seconds = 50 }")
    .is_all();
  }

  #[test]
  fn the_same_upstream_with_other_options_is_another_pool() {
    http(
      "upstream a { ip_hash; server 10.0.0.1; server 10.0.0.2; }
       server {
         location /a { proxy_pass http://a; }
         location /b { proxy_next_upstream off; proxy_pass http://a; }
         location /c { proxy_ssl_verify on; proxy_ssl_trusted_certificate ca.pem; proxy_ssl_name a.test; proxy_pass https://a; }
         location /d { grpc_pass grpc://a; }
       }",
    )
    .has("name = \"a\"\nservers = [\"10.0.0.1:80\", \"10.0.0.2:80\"]\nbalance = \"hash\"\nhash = \"client\"\n[[")
    .has("retry = { attempts = 1 }")
    .has("tls = { authorities = \"/n/ca.pem\", name = \"a.test\" }")
    .has("http2 = true")
    .says("the whole address counts here");
  }
}
