//! Who may come in and how often: `allow`, `auth_basic`, `limit_req` and the like.

use crate::import::{Import, Rule};
use crate::logic::Logic;
use crate::out::{Entries, Section, entry, table};
use crate::read::Directive;
use crate::scope::{Meaning, Scope, is_true, variables};
use crate::values::networks_of;
use crate::words::{size, time};

/// As NGINX's documentation says it for `keys_zone`.
const ANSWERS_IN_A_MEGABYTE: u64 = 8000;
const NOT_KEPT: &str = "So nothing is kept here";

impl<'a> Import<'a> {
  /// The rules between `rewrite` and the servers, in the order of NGINX.
  pub fn access(&mut self, scope: &Scope<'a>, ask: Option<Entries>) -> Vec<Rule> {
    let mut rules = self.limits_of(scope);
    let denied = self.denied(&scope.group(&["allow", "deny"]));
    let password = self.password(scope);
    let is_any = scope
      .last("satisfy")
      .is_some_and(|one| one.word(0) == "any");
    self.notes.done_all(scope.last("satisfy"));
    let has_more = password.is_some() || ask.is_some();
    // With `satisfy any`, whoever has the right address needs nothing else.
    let others = match is_any && denied != Logic::Never {
      true => denied.clone(),
      false => Logic::Always,
    };
    if denied != Logic::Never && !(is_any && has_more) {
      rules.push(Rule::new(denied, forbidden()));
    }
    for more in [password, ask].into_iter().flatten() {
      rules.push(Rule::new(others.clone(), more));
    }
    for one in scope.own("limit_except") {
      rules.extend(self.limit_except(one, scope));
    }
    rules
  }

  /// When `allow` and `deny` turn a client away. The first line that fits counts.
  pub fn denied(&mut self, lines: &[&'a Directive]) -> Logic {
    let mut denied = Logic::Never;
    let mut networks: Vec<String> = Vec::new();
    let mut lines = lines.iter().rev().peekable();
    while let Some(line) = lines.next() {
      self.notes.done(line);
      let is_deny = line.name == "deny";
      let word = line.word(0);
      match word {
        "all" => {
          denied = if is_deny { Logic::Always } else { Logic::Never };
          continue;
        }
        "unix:" => self
          .notes
          .not_needed(line, "the gateway doesn't listen on Unix sockets"),
        _ if networks_of(word).is_empty() => self.notes.missing(line, "it is no address"),
        _ => networks.insert(0, word.to_owned()),
      }
      let is_last = lines
        .peek()
        .is_none_or(|next| next.name != line.name || next.word(0) == "all");
      if is_last && !networks.is_empty() {
        let test = Logic::one_of("client", &std::mem::take(&mut networks));
        denied = match is_deny {
          true => test.or(denied),
          false => test.not().and(denied),
        };
      }
    }
    denied
  }

  fn password(&mut self, scope: &Scope<'a>) -> Option<Entries> {
    let one = scope.last("auth_basic")?;
    let file = scope.last("auth_basic_user_file");
    if one.word(0) == "off" {
      self.notes.done(one);
      return None;
    }
    let Some(file) = file else {
      self
        .notes
        .not_needed(one, "it has no effect without auth_basic_user_file");
      return None;
    };
    let is_plain = |word: &str| variables(word).is_empty() && !word.contains(['"', '\\']);
    if !is_plain(one.word(0)) || !is_plain(file.word(0)) {
      self
        .notes
        .missing(one, "the realm and the file are plain texts here");
      return Some(forbidden());
    }
    self.notes.done_all([one, file]);
    self.hint(
      "Passwords count when they are kept with bcrypt (`htpasswd -B`), SHA-256 or SHA-512. Those \
       that `htpasswd` made with MD5 begin with `$apr1$` and have to be set again.",
    );
    let file = self.conf_file(file.word(0));
    let password = vec![entry("file", file), entry("realm", one.word(0))];
    Some(vec![entry("password", table(password))])
  }

  fn limit_except(&mut self, one: &'a Directive, scope: &Scope<'a>) -> Vec<Rule> {
    let mut methods: Vec<String> = one.texts().map(str::to_ascii_uppercase).collect();
    if methods.iter().any(|method| method == "GET") {
      methods.push("HEAD".to_owned());
    }
    self.notes.done(one);
    let others = Logic::one_of("method", &methods).not();
    let inner = Scope {
      chain: vec![one.inner()],
      ..scope.clone()
    };
    let mut rules = self.access(&inner, None);
    for rule in &mut rules {
      rule.when = others.clone().and(rule.when.clone());
    }
    rules
  }

  fn limits_of(&mut self, scope: &Scope<'a>) -> Vec<Rule> {
    let mut rules = Vec::new();
    for kind in ["limit_conn", "limit_req"] {
      for one in scope.group(&[kind]) {
        match self.limit(one, scope) {
          Ok(rule) => {
            rules.push(rule);
            self.notes.done(one);
          }
          Err(why) => self.notes.missing(one, &why),
        }
      }
    }
    if let Some(one) = scope.last("limit_rate") {
      match (size(one.word(0)), variables(one.word(0)).is_empty()) {
        (Ok(0), _) => self.notes.done(one),
        (Ok(bytes), _) => {
          let limiter = vec![
            entry("by", "${request_id}"),
            entry("bytes_per_second", bytes.min(u32::MAX.into())),
          ];
          let name = self.limiter("speed", one, limiter);
          rules.push(Rule::always(vec![entry("limit", name)]));
          self.notes.done(one);
        }
        (Err(_), false) => self.notes.missing(one, "the speed is a number here"),
        (Err(why), true) => self.notes.missing(one, &why),
      }
    }
    if let Some(one) = scope.last("limit_rate_after") {
      self
        .notes
        .missing(one, "the limit counts from the first byte on");
    }
    rules
  }

  /// `limit_req` and `limit_conn`, with the zone that they name.
  fn limit(&mut self, one: &Directive, scope: &Scope<'a>) -> Result<Rule, String> {
    let is_req = one.name == "limit_req";
    let (kind, zone) = match is_req {
      true => ("limit_req_zone", option(one, "zone").unwrap_or_default()),
      false => ("limit_conn_zone", one.word(0)),
    };
    let there_is_none = || format!("there is no zone {zone:?}");
    let known = self
      .zones
      .get(&(kind, zone))
      .copied()
      .ok_or_else(there_is_none)?;
    let key = known.word(0);
    let mut limiter = vec![entry("by", self.template(key, scope)?)];
    if is_req {
      let rate = option(known, "rate").unwrap_or("1r/s");
      let wrong = || format!("{rate:?} is no rate");
      let (requests, unit) = rate.split_once("r/").ok_or_else(wrong)?;
      let requests: u32 = requests
        .parse()
        .ok()
        .filter(|rate| *rate > 0)
        .ok_or_else(wrong)?;
      let seconds = if unit == "m" { 60 } else { 1 };
      let common = common_divisor(requests, seconds);
      let (requests, seconds) = (requests / common, seconds / common);
      let burst = option(one, "burst")
        .and_then(|burst| burst.parse::<u32>().ok())
        .unwrap_or(0);
      limiter.push(entry("requests", requests));
      if seconds > 1 {
        limiter.push(entry("seconds", seconds));
      }
      // There, one request and the burst may come at once. Here, all of one period and the burst.
      let burst_here = (burst + 1).saturating_sub(requests);
      if burst_here > 0 {
        limiter.push(entry("burst", burst_here));
      }
      if requests > burst + 1 {
        self.hint(
          "`limit_req` with 10 requests a second lets one through every 100 ms. A limiter with \
           `requests = 10` also takes all 10 at once.",
        );
      }
      if burst > 0 && !one.texts().any(|word| word == "nodelay") {
        let how = "requests of the burst go through at once, NGINX makes them wait";
        self.notes.different(one, how);
      }
    } else {
      let most: u32 = one
        .word(1)
        .parse()
        .map_err(|_| "it needs a number".to_owned())?;
      limiter.push(entry("concurrent", most));
    }
    let start = if is_req { "limit_req" } else { "limit_conn" };
    let status = scope.last(&format!("{start}_status"));
    let code = status
      .and_then(|one| one.word(0).parse::<u16>().ok())
      .unwrap_or(503);
    if code != 429 {
      limiter.push(entry("status", code));
    }
    let trial = scope.last(&format!("{start}_dry_run"));
    if trial.is_some_and(|one| one.word(0) == "on") {
      limiter.push(entry("dry_run", true));
    }
    self
      .notes
      .done_all([Some(known), status, trial].into_iter().flatten());
    let name = self.limiter(zone, known, limiter);
    // Requests without a key don't count. That is how people make exceptions.
    let when = match variables(key).as_slice() {
      [only] if !["remote_addr", "binary_remote_addr", "server_name"].contains(&only.as_str()) => {
        match self.meaning(only, scope)? {
          Meaning::Field(field) => Logic::test(field),
          Meaning::Template(_) => Logic::Always,
        }
      }
      _ => Logic::Always,
    };
    Ok(Rule::new(when, vec![entry("limit", name)]))
  }

  fn limiter(&mut self, wish: &str, from: &Directive, limiter: Entries) -> String {
    let key = format!("limiter {limiter:?}");
    if let Some(name) = self.made.get(&key) {
      return name.clone();
    }
    let name = self.names.new_name("limiter", wish);
    let mut entries = vec![entry("name", name.as_str())];
    entries.extend(limiter);
    let comment = format!("{} {}", from.place, from.show());
    self
      .limiters
      .push(Section::new("[[limiters]]", comment, entries));
    self.made.insert(key, name.clone());
    name
  }

  /// The rules of `proxy_cache` and `fastcgi_cache`.
  pub fn cache(&mut self, prefix: &str, scope: &Scope<'a>) -> Vec<Rule> {
    let get = |name: &str| scope.last(&format!("{prefix}_cache{name}"));
    let Some(one) = get("").filter(|one| one.word(0) != "off") else {
      return Vec::new();
    };
    let kind = if prefix == "fastcgi" {
      "fastcgi_cache_path"
    } else {
      "proxy_cache_path"
    };
    let Some(path) = self.zones.get(&(kind, one.word(0))).copied() else {
      self.notes.missing(one, "there is no zone with this name");
      return Vec::new();
    };
    let mut caching = vec![entry("in", self.cache_of(one.word(0), path))];
    let mut statuses = Entries::new();
    for valid in scope.group(&[&format!("{prefix}_cache_valid")]) {
      let mut words: Vec<&str> = valid.texts().collect();
      let Some(Ok(time)) = words.pop().map(time) else {
        self.notes.missing(valid, "it has no time");
        continue;
      };
      let time = crate::words::seconds(time);
      match words.as_slice() {
        [] => statuses.extend(["200", "301", "302"].map(|code| entry(code, time))),
        many => statuses.extend(many.iter().map(|code| match *code {
          "any" => entry("200-599", time),
          code => entry(code, time),
        })),
      }
      self.notes.done(valid);
    }
    if let [(code, time)] = statuses.as_slice()
      && code == "200"
    {
      caching.push(("seconds".to_owned(), time.clone()));
    } else if !statuses.is_empty() {
      caching.push(entry("statuses", table(statuses)));
    }
    // Without all of its key or of its exceptions, it would show answers to the wrong clients.
    let mut is_safe = true;
    if let Some(key) = get("_key") {
      is_safe &= self.cache_key(key, scope, &mut caching);
    }
    if let Some(ignored) = scope.last(&format!("{prefix}_ignore_headers")) {
      let has = |name: &str| ignored.texts().any(|word| word.eq_ignore_ascii_case(name));
      if has("Cache-Control") || has("Expires") || has("Set-Cookie") {
        caching.push(entry("ignore_server", true));
      }
      self.notes.done(ignored);
    }
    if let Some(stale) = get("_use_stale") {
      if stale.word(0) != "off" {
        caching.push(entry("stale_on_error_seconds", 86_400_u32));
        if stale.texts().any(|word| word == "updating") {
          caching.push(entry("stale_while_refresh_seconds", 86_400_u32));
        }
      }
      self.notes.done(stale);
    }
    self.notes.done_all(get("_background_update"));
    self.notes.done(one);
    self.hint(
      "NGINX keeps answers for everybody, also those to clients with cookies. The gateway only does \
       this when the server says so with `Cache-Control: public`, or with `without_cookies = true` \
       in the rule, which keeps the cookies from the server.",
    );
    let mut when = Logic::Always;
    for name in [
      format!("{prefix}_cache_bypass"),
      format!("{prefix}_no_cache"),
    ] {
      let Some(one) = scope.last(&name) else {
        continue;
      };
      for word in one.texts() {
        match self.has_text(word, scope) {
          Ok(logic) => {
            when = when.and(logic.not());
            self.notes.done(one);
          }
          Err(why) => {
            self.notes.missing(one, &format!("{why}. {NOT_KEPT}"));
            is_safe = false;
          }
        }
      }
    }
    match is_safe {
      true => vec![Rule::new(when, vec![entry("cache", table(caching))])],
      false => Vec::new(),
    }
  }

  /// Whether a text with variables is neither empty nor `0`.
  fn has_text(&mut self, text: &str, scope: &Scope<'a>) -> Result<Logic, String> {
    let mut logic = Logic::Never;
    for name in variables(text) {
      let one = match self.has_variable_values(&name, scope) {
        true => {
          let Meaning::Field(field) = self.meaning(&name, scope)? else {
            return Err(format!("a condition can't ask about ${name} here"));
          };
          is_true(&field)
        }
        false => self.holds(&name, scope)?,
      };
      logic = logic.or(one);
    }
    Ok(logic)
  }

  /// Whether the key is the same here.
  fn cache_key(&mut self, one: &Directive, scope: &Scope<'a>, caching: &mut Entries) -> bool {
    let usual = [
      "scheme",
      "proxy_host",
      "host",
      "http_host",
      "server_name",
      "request_uri",
      "uri",
    ];
    let more = ["is_args", "args", "query_string", "request_method"];
    let names = variables(one.word(0));
    let others: Vec<&String> = names
      .iter()
      .filter(|name| !usual.contains(&name.as_str()) && !more.contains(&name.as_str()))
      .collect();
    let has = |some: &[&str]| names.iter().any(|name| some.contains(&name.as_str()));
    let mut key = Vec::new();
    for name in &others {
      match self.meaning(name, scope) {
        Ok(meaning) => key.push(meaning.template()),
        Err(why) => {
          self.notes.missing(one, &format!("{why}. {NOT_KEPT}"));
          return false;
        }
      }
    }
    if !has(&["request_uri", "args", "query_string"])
      && names.iter().all(|n| !n.starts_with("arg_"))
    {
      caching.push(entry("without_query", vec!["*"]));
    }
    if !key.is_empty() {
      caching.push(entry("key", key));
    }
    self.notes.done(one);
    true
  }

  fn cache_of(&mut self, zone: &str, path: &Directive) -> String {
    let key = format!("cache {zone}");
    if let Some(name) = self.made.get(&key) {
      return name.clone();
    }
    let name = self.names.new_name("cache", zone);
    let mut entries = vec![entry("name", name.as_str())];
    let folder = path.word(0);
    let place = Self::own_place(folder);
    let most = option(path, "max_size")
      .and_then(|text| size(text).ok())
      .unwrap_or(1 << 30);
    let mb = u32::try_from(most >> 20).unwrap_or(u32::MAX).max(1);
    let mut disk = vec![
      entry("folder", place.as_deref().unwrap_or(folder)),
      entry("mb", mb),
    ];
    // NGINX gives a size for the list of its answers.
    let zone = option(path, "keys_zone").and_then(|zone| zone.split(':').nth(1));
    if let Some(list) = zone.and_then(|text| size(text).ok()) {
      let answers = (list >> 10) * ANSWERS_IN_A_MEGABYTE / 1024;
      disk.push(entry(
        "answers",
        u32::try_from(answers).unwrap_or(u32::MAX).max(1),
      ));
    }
    entries.push(entry("disk", table(disk)));
    let comment = format!("{} {}", path.place, path.show());
    self
      .caches
      .push(Section::new("[[caches]]", comment, entries));
    self.notes.done(path);
    self.hint(
      "A cache begins empty, because the gateway can't read what NGINX has kept. It needs a folder \
       of its own: what NGINX has in /var/cache/nginx is in /var/cache/limentin here.",
    );
    self.made.insert(key, name.clone());
    name
  }
}

pub fn forbidden() -> Entries {
  vec![entry("answer", table(vec![entry("status", 403_u16)]))]
}

/// The value of `name=value` among the words.
pub fn option<'b>(one: &'b Directive, name: &str) -> Option<&'b str> {
  let mut words = one.texts();
  words.find_map(|word| word.strip_prefix(name)?.strip_prefix('='))
}

fn common_divisor(one: u32, other: u32) -> u32 {
  match one.checked_rem(other) {
    None => one,
    Some(rest) => common_divisor(other, rest),
  }
}

#[cfg(test)]
mod tests {
  use crate::testing::{http, server};

  const TO: &str = "proxy_set_header Host $host; proxy_pass http://127.0.0.1:81;";

  #[test]
  fn the_first_address_that_fits_counts() {
    server(&format!(
      "location /a {{ allow 10.0.0.0/8; allow 192.168.1.1; deny all; {TO} }}
       location /b {{ deny 10.0.0.1; deny 10.0.0.2; {TO} }}
       location /c {{ allow 10.0.0.1; deny 10.0.0.0/8; {TO} }}
       location /d {{ limit_except GET POST {{ deny all; }} {TO} }}"
    ))
    .has("{ when = \"client not in ['10.0.0.0/8', '192.168.1.1']\", answer = { status = 403 } },")
    .has("{ when = \"client in ['10.0.0.1', '10.0.0.2']\", answer = { status = 403 } },")
    .has(
      "{ when = \"client != '10.0.0.1' && client == '10.0.0.0/8'\", answer = { status = 403 } },",
    )
    .has("{ when = \"method not in ['GET', 'POST', 'HEAD']\", answer = { status = 403 } },")
    .is_all();
  }

  #[test]
  fn an_address_or_a_password_can_be_enough() {
    server(&format!(
      "auth_basic Who; auth_basic_user_file users;
       location /a {{ satisfy any; allow 10.0.0.1; deny all; {TO} }}
       location /b {{ allow 10.0.0.1; deny all; {TO} }}
       location /c {{ auth_basic off; {TO} }}"
    ))
    .has(
      "path = \"/a*\"
       pool = \"127-0-0-1-81\"
       rules = [
       { when = \"client != '10.0.0.1'\", password = { file = \"/n/users\", realm = \"Who\" } },",
    )
    .has(
      "{ when = \"client != '10.0.0.1'\", answer = { status = 403 } },
       { password = { file = \"/n/users\", realm = \"Who\" } },",
    )
    .has("path = \"/c*\"\npool = \"127-0-0-1-81\"\n[[")
    .is_all();
  }

  #[test]
  fn zones_become_limiters() {
    let imported = http(&format!(
      "limit_req_zone $binary_remote_addr zone=one:10m rate=10r/s;
       limit_req_zone $binary_remote_addr zone=slow:10m rate=30r/m;
       limit_conn_zone $binary_remote_addr zone=each:10m;
       server {{
         location /a {{ limit_req zone=one burst=20 nodelay; limit_req_status 429; {TO} }}
         location /b {{ limit_req zone=slow; limit_conn each 5; limit_rate 100k; {TO} }}
         location /c {{ limit_req zone=gone; {TO} }}
       }}"
    ));
    imported
      .has("name = \"one\"\nby = \"${client}\"\nrequests = 10\nburst = 11")
      .has("name = \"each\"\nby = \"${client}\"\nconcurrent = 5\nstatus = 503")
      .has("name = \"slow\"\nby = \"${client}\"\nrequests = 1\nseconds = 2\nstatus = 503")
      .has("by = \"${request_id}\"\nbytes_per_second = 102400")
      .has("{ limit = \"each\" },\n{ limit = \"slow\" },\n{ limit = \"speed\" },")
      .says("there is no zone \"gone\"");
    assert_eq!(imported.report.missing, 1);
  }

  #[test]
  fn a_cache_keeps_what_the_other_one_kept() {
    http(&format!(
      "proxy_cache_path /var/cache/a levels=1:2 keys_zone=a:10m max_size=1g;
       server {{
         location / {{
           proxy_cache a; proxy_cache_valid 200 302 10m; proxy_cache_valid 404 1m;
           proxy_cache_use_stale error updating; proxy_cache_bypass $cookie_n; proxy_no_cache $cookie_n;
           {TO}
         }}
         location /any {{ proxy_cache a; proxy_cache_valid any 1m; proxy_ignore_headers Set-Cookie Cache-Control; {TO} }}
       }}"
    ))
    .has("[[caches]]\nname = \"a\"\ndisk = { folder = \"/var/cache/a\", mb = 1024, answers = 80000 }")
    .has(
      "{ when = \"!(cookie.n && cookie.n != '0')\", cache = { in = \"a\", statuses = { 200 = 600, 302 = 600, 404 = 60 }, stale_on_error_seconds = 86400, stale_while_refresh_seconds = 86400 } },",
    )
    .has("cache = { in = \"a\", statuses = { 200-599 = 60 }, ignore_server = true }")
    .is_all();
  }

  #[test]
  fn nothing_is_kept_when_its_key_or_an_exception_is_lost() {
    for lost in [
      "proxy_cache_key $host$uri$ssl_client_fingerprint;",
      "proxy_no_cache $ssl_client_fingerprint;",
      "proxy_cache_bypass $cookie_n$ssl_client_fingerprint;",
    ] {
      let imported = http(&format!(
        "proxy_cache_path /var/cache/a keys_zone=a:10m;
         server {{ location / {{ proxy_cache a; proxy_cache_valid 1m; {lost} {TO} }} }}"
      ));
      imported.has_not("cache = {").says("nothing is kept here");
    }
  }
}
