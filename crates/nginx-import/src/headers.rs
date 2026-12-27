//! Headers for servers and for clients, and what becomes of errors.

use crate::import::{Cases, Import, Rule};
use crate::logic::{Logic, quote};
use crate::out::{Entries, entry, table};
use crate::read::Directive;
use crate::scope::{Meaning, Scope, variables};
use crate::words::{plain_in_regex, regex, time};

/// What servers get, apart from what the client sent.
#[derive(Default)]
pub struct ForServers {
  pub rules: Vec<Rule>,
  /// Whether they still see for which host the client asked.
  pub keeps_host: bool,
}

/// Headers that belong to one connection, or that say how long a body is.
const OF_CONNECTION: [&str; 7] = [
  "connection",
  "content-length",
  "keep-alive",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
];

impl<'a> Import<'a> {
  /// `proxy_set_header`, or `grpc_set_header`. `own_hosts` is what NGINX says by itself.
  pub fn for_servers(&mut self, prefix: &str, own_hosts: &Cases, scope: &Scope<'a>) -> ForServers {
    let mut all = ForServers::default();
    let own = own_hosts.iter();
    let own = own.map(|(when, host)| Rule::new(when.clone(), set("Host", host).entries));
    let mut says_host = false;
    for one in scope.group(&[&format!("{prefix}_set_header")]) {
      let name = one.word(0).to_ascii_lowercase();
      let value = one.word(1).replace(['{', '}'], "");
      if OF_CONNECTION.contains(&name.as_str()) {
        self
          .notes
          .not_needed(one, "the gateway does this by itself, also for WebSockets");
        continue;
      }
      let is_host = ["$host", "$http_host"].contains(&value.as_str());
      match (name.as_str(), value.as_str()) {
        ("host", _) => {
          says_host = true;
          if is_host {
            all.keeps_host = true;
          }
          let is_whole = value == "$http_host" || value == "$host:$server_port";
          if is_whole || (is_host && scope.usual_port) {
            self.notes.done(one);
            continue;
          }
          if value == "$proxy_host" {
            all.rules.extend(own.clone());
            self.notes.done(one);
            continue;
          }
        }
        (
          "x-forwarded-for",
          "$proxy_add_x_forwarded_for" | "$remote_addr" | "$http_x_forwarded_for",
        )
        | ("x-forwarded-proto", "$scheme") => {
          self.notes.not_needed(one, "the gateway sets it by itself");
          continue;
        }
        ("forwarded", "") => {
          self
            .notes
            .not_needed(one, "what a client says there never gets to a server");
          continue;
        }
        ("x-forwarded-host", _) if is_host || value == "$host:$server_port" => {
          self.notes.not_needed(one, "the gateway sets it by itself");
          continue;
        }
        ("x-forwarded-for" | "x-forwarded-proto" | "x-forwarded-host" | "forwarded", _) => {
          let why = "the gateway sets it by itself, to what it knows about the client. Name the \
                     proxies before it in trusted_proxies, and it takes what they say";
          self.notes.different(one, why);
          continue;
        }
        _ => {}
      }
      if one.word(1).is_empty() {
        all.rules.push(remove("headers", one.word(0)));
        self.notes.done(one);
        continue;
      }
      match self.cases(one.word(1), scope) {
        Ok(cases) => {
          for (when, value) in cases {
            // It has just been copied from the answer to a question.
            if value == format!("${{header.{name}}}") {
              continue;
            }
            let when = scope.bind(when, &value);
            all
              .rules
              .push(Rule::new(when, set(one.word(0), &value).entries));
          }
          self.notes.done(one);
        }
        Err(why) => {
          self.notes.missing(one, &why);
          if name != "host" {
            // NGINX overwrites what the client says there, and the server believes it.
            all.rules.push(remove("headers", one.word(0)));
          }
        }
      }
    }
    if !says_host {
      all.rules.splice(0..0, own);
    }
    all
  }

  /// `add_header`, `expires` and what else changes the headers of answers.
  pub fn for_clients(&mut self, scope: &Scope<'a>) -> Vec<Rule> {
    let mut rules = Vec::new();
    for one in scope.group(&["add_header"]) {
      match self.add_header(one, scope) {
        Ok(more) => {
          rules.extend(more);
          self.notes.done(one);
        }
        Err(why) => self.notes.missing(one, &why),
      }
    }
    if let Some(one) = scope.last("expires") {
      match self.expires(one, scope) {
        Ok(more) => {
          rules.extend(more);
          self.notes.done(one);
        }
        Err(why) => self.notes.missing(one, &why),
      }
    }
    rules
  }

  pub fn add_header(&mut self, one: &Directive, scope: &Scope<'a>) -> Result<Vec<Rule>, String> {
    let is_always = one.word(2) == "always";
    let status = if is_always {
      Logic::Always
    } else {
      Logic::test("status < 400")
    };
    let name = one.word(0);
    if name.eq_ignore_ascii_case("alt-svc") && one.word(1).contains("h3") {
      self
        .notes
        .not_needed(one, "the gateway says by itself where it has HTTP/3");
      return Ok(Vec::new());
    }
    let mut rules = Vec::new();
    for (when, value) in self.cases(one.word(1), scope)? {
      let mut when = when.and(status.clone());
      // A header without a value isn't sent.
      if let [only] = variables(one.word(1)).as_slice()
        && value.starts_with("${")
        && value.split('}').nth(1) == Some("")
        && let Ok(Meaning::Field(field)) = self.meaning(only, scope)
        && ["table.", "header.", "cookie.", "query.", "answer."]
          .iter()
          .any(|start| field.starts_with(start))
      {
        when = when.and(Logic::test(field));
      }
      if value.is_empty() {
        continue;
      }
      let when = scope.bind(when, &value);
      let headers = table(vec![entry("add", table(vec![entry(name, value)]))]);
      rules.push(Rule::new(when, vec![entry("answer_headers", headers)]));
    }
    Ok(rules)
  }

  pub fn expires(&mut self, one: &Directive, scope: &Scope<'a>) -> Result<Vec<Rule>, String> {
    let is_good = Logic::test("status < 400");
    let word = one.word(0);
    let mut rules = Vec::new();
    if word == "modified" {
      return Err("the time counts from the request on, and not from the last change".to_owned());
    }
    let mut cases = vec![(Logic::Always, word.to_owned())];
    if let [name] = variables(word).as_slice() {
      cases = self.values(name, scope)?;
    }
    for (when, value) in cases {
      let control = match value.as_str() {
        "off" | "" => continue,
        "max" => "max-age=315360000".to_owned(),
        "epoch" => "no-cache".to_owned(),
        value if value.starts_with('-') => "no-cache".to_owned(),
        value if value.starts_with('@') => {
          return Err("a time of the day can't be written here".to_owned());
        }
        value => format!(
          "max-age={}",
          time(value.trim_start_matches('+')).map(|time| time.as_secs())?
        ),
      };
      let headers = table(vec![entry(
        "add",
        table(vec![entry("Cache-Control", control)]),
      )]);
      let entries = vec![entry("answer_headers", headers)];
      rules.push(Rule::new(when.and(is_good.clone()), entries));
    }
    self.hint(
      "`expires` becomes `Cache-Control` alone. The old header `Expires` only counts for programs \
       that don't know the new one.",
    );
    Ok(rules)
  }

  /// What a variable can be, and when. The last one that holds counts.
  ///
  /// # Errors
  /// When its values aren't known.
  pub fn values(&mut self, name: &str, scope: &Scope<'a>) -> Result<Vec<(Logic, String)>, String> {
    if let Some(value) = scope.fixed.get(name) {
      return Ok(vec![(Logic::Always, value.clone())]);
    }
    if let Some(assigned) = scope.set.get(name) {
      let first = (Logic::Always, assigned.first.clone());
      return Ok(
        std::iter::once(first)
          .chain(assigned.changes.iter().cloned())
          .collect(),
      );
    }
    if self.has_variable_values(name, scope) {
      return self.source_cases(name, scope);
    }
    let values = self.source_values(name);
    if values.is_empty() {
      return Err(format!("the values of ${name} aren't known in advance"));
    }
    let field = self.source_field(name, scope)?;
    let mut cases = Vec::new();
    for value in values {
      let when = match cases.is_empty() {
        true => Logic::Always,
        false => Logic::Test(format!("{field} == {}", quote(value))),
      };
      cases.push((when, value.to_owned()));
    }
    Ok(cases)
  }

  /// What NGINX changes in the headers of a server: hides, redirects and cookies.
  pub fn of_answers(&mut self, prefix: &str, scope: &Scope<'a>, fixes: bool) -> Vec<Rule> {
    let get = |name: &str| scope.group(&[&format!("{prefix}_{name}")]);
    let mut rules = Vec::new();
    let hidden: Vec<String> = get("hide_header")
      .iter()
      .map(|one| one.word(0).to_owned())
      .collect();
    if !hidden.is_empty() {
      let headers = table(vec![entry("remove", hidden)]);
      rules.push(Rule::always(vec![entry("answer_headers", headers)]));
    }
    self.notes.done_all(get("hide_header"));
    for one in get("pass_header") {
      self.notes.not_needed(
        one,
        "headers of servers go through, except those of the connection",
      );
    }
    let redirects = get("redirect");
    if fixes && redirects.iter().all(|one| one.word(0) == "default") {
      rules.push(Rule::always(vec![entry("fix_redirects", true)]));
      self.notes.done_all(redirects);
    } else {
      for one in redirects {
        match self.proxy_redirect(one, scope) {
          Ok(more) => {
            rules.extend(more);
            self.notes.done(one);
          }
          Err(why) => self.notes.missing(one, &why),
        }
      }
    }
    let mut cookies = Entries::new();
    for one in get("cookie_domain")
      .into_iter()
      .filter(|one| one.word(0) != "off")
    {
      match self.template(one.word(1), scope) {
        Ok(domain) if !domain.contains("${") => cookies.push(entry("domain", domain)),
        _ => self.notes.missing(one, "the domain is a plain text here"),
      }
      self.notes.done(one);
    }
    for one in get("cookie_path")
      .into_iter()
      .filter(|one| one.word(0) != "off")
    {
      let path = one.word(1);
      let mut words = path.split(';').map(str::trim);
      if let Some(path) = words.next().filter(|path| path.starts_with('/')) {
        cookies.push(entry("path", path));
      }
      // An old way to add flags: `proxy_cookie_path / "/; Secure"`.
      cookies.extend(words.filter_map(cookie_flag));
      match one.word(0) {
        "/" => self.notes.done(one),
        _ => self
          .notes
          .different(one, "all cookies get this path, whatever they had"),
      }
    }
    for one in get("cookie_flags")
      .into_iter()
      .filter(|one| one.word(0) != "off")
    {
      cookies.extend(one.texts().skip(1).filter_map(cookie_flag));
      match one.word(0).starts_with('~') {
        true => self.notes.done(one),
        false => self.notes.different(one, "all cookies get these flags"),
      }
    }
    if !cookies.is_empty() {
      let mut once = Entries::new();
      for (key, value) in cookies {
        once.retain(|(other, _)| *other != key);
        once.push((key, value));
      }
      rules.push(Rule::always(vec![entry("cookies", table(once))]));
    }
    rules
  }

  fn proxy_redirect(&mut self, one: &Directive, scope: &Scope<'a>) -> Result<Vec<Rule>, String> {
    let from = one.word(0);
    if from == "off" || from == "default" {
      return Ok(Vec::new());
    }
    let to = match from.strip_prefix('~') {
      Some(_) => one.word(1).to_owned(),
      None => format!("{}$rest", one.word(1)),
    };
    let mut inner = scope.clone();
    let pattern = match from.strip_prefix('~') {
      Some(text) => {
        let (text, ignore_case) = text
          .strip_prefix('*')
          .map_or((text, false), |text| (text, true));
        let (pattern, names) = regex(text, ignore_case)?;
        inner.brackets = Some(crate::scope::Brackets { names, test: None });
        pattern
      }
      None => {
        if !variables(from).is_empty() {
          return Err("the address of the server is a plain text here".to_owned());
        }
        let names = vec!["rest".to_owned()];
        inner.brackets = Some(crate::scope::Brackets { names, test: None });
        format!("^{}(.*)$", plain_in_regex(from))
      }
    };
    let when = Logic::Test(format!("answer.location ~ {}", quote(&pattern)));
    let to = self.template(&to, &inner)?;
    let headers = table(vec![entry("set", table(vec![entry("Location", to)]))]);
    Ok(vec![Rule::new(
      when,
      vec![entry("answer_headers", headers)],
    )])
  }

  /// `auth_request_set`: values from the answer of the service that was asked. Says which headers
  /// have to be copied from there.
  pub fn asked_values(&mut self, scope: &mut Scope<'a>) -> Vec<String> {
    let mut copied: Vec<String> = Vec::new();
    for one in scope.group(&["auth_request_set"]) {
      let name = one.word(0).trim_start_matches('$').to_owned();
      let header = one.word(1).strip_prefix("$upstream_http_");
      match header.or_else(|| one.word(1).strip_prefix("$sent_http_")) {
        Some(header) if header != "set_cookie" => {
          let shown: Vec<String> = header.split('_').map(capital).collect();
          let shown = shown.join("-");
          if !copied.contains(&shown) {
            copied.push(shown);
          }
          let first = format!("$http_{header}");
          let changes = Vec::new();
          scope
            .set
            .insert(name, crate::scope::Assigned { first, changes });
          self.notes.done(one);
        }
        _ => {
          let why = "only headers of the answer can be kept, and they go to the server";
          self.notes.missing(one, why);
        }
      }
    }
    copied
  }
}

fn capital(word: &str) -> String {
  let mut letters = word.chars();
  let first = letters.next().map(|letter| letter.to_ascii_uppercase());
  first.into_iter().chain(letters).collect()
}

fn cookie_flag(word: &str) -> Option<(String, crate::out::Value)> {
  match word.to_ascii_lowercase().split_once('=') {
    None if word.eq_ignore_ascii_case("secure") => Some(entry("secure", true)),
    None if word.eq_ignore_ascii_case("httponly") => Some(entry("http_only", true)),
    Some(("samesite", value)) => Some(entry("same_site", capital(value))),
    _ => None,
  }
}

fn set(name: &str, value: &str) -> Rule {
  let headers = table(vec![entry("set", table(vec![entry(name, value)]))]);
  Rule::always(vec![entry("headers", headers)])
}

fn remove(what: &str, name: &str) -> Rule {
  let headers = table(vec![entry("remove", vec![name])]);
  Rule::always(vec![entry(what, headers)])
}

#[cfg(test)]
mod tests {
  use crate::testing::{http, server};

  #[test]
  fn servers_get_the_host_that_nginx_would_send() {
    http(
      "map $http_x $app { default http://10.0.0.1; b http://10.0.0.2; }
       server {
         location /a { proxy_pass http://127.0.0.1:81; }
         location /b { proxy_set_header Host $host; proxy_pass http://127.0.0.1:81; }
         location /c { proxy_set_header Host $proxy_host; proxy_pass http://unix:/run/a.sock; }
         location /d { proxy_pass $app; }
       }",
    )
    .has("path = \"/a*\"\npool = \"127-0-0-1-81\"\nrules = [{ fix_redirects = true, headers = { set = { Host = \"127.0.0.1:81\" } } }]")
    .has("path = \"/b*\"\npool = \"127-0-0-1-81\"\n[[")
    .has("headers = { set = { Host = \"localhost\" } }")
    .has("{ when = \"table.app == 'http://10.0.0.2'\", headers = { set = { Host = \"10.0.0.2\" } } },")
    .is_all();
  }

  #[test]
  fn headers_that_the_gateway_sets_itself_are_left_out() {
    server(
      "location / {
         proxy_set_header Host $http_host; proxy_set_header Upgrade $http_upgrade;
         proxy_set_header Connection upgrade; proxy_set_header Forwarded '';
         proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
         proxy_set_header X-Real-IP $remote_addr; proxy_set_header Accept-Encoding '';
         proxy_set_header X-Start \"t=${msec}\";
         proxy_pass http://127.0.0.1:81;
       }",
    )
    .has(
      "rules = [
         { headers = { set = { X-Real-IP = \"${client}\", X-Start = \"t=${time.unix}\" }, remove = [\"Accept-Encoding\"] } },
       ]",
    )
    .is_all();
    server("location / { proxy_set_header X-Forwarded-For 1; proxy_pass http://127.0.0.1:81; }")
      .has_not("Forwarded")
      .says("Name the proxies before it in trusted_proxies");
  }

  #[test]
  fn clients_get_the_same_headers() {
    server(
      "add_header X-A \"a $host\" always; add_header X-B b;
       location /a { return 204; }
       location /b { add_header X-C c; expires 7d; return 204; }
       location /d { expires off; return 204; }",
    )
    .has("{ answer_headers = { add = { X-A = \"a ${host}\" } } },")
    .has("{ when = \"status < 400\", answer_headers = { add = { X-B = \"b\" } } },")
    .has("answer_headers = { add = { X-C = \"c\", Cache-Control = \"max-age=604800\" } } },")
    .is_all();
  }

  #[test]
  fn a_header_can_depend_on_the_answer() {
    http(
      "map $sent_http_content_type $frames { default ''; ~*text/html DENY; }
       server { add_header X-Frame-Options $frames always; location / { proxy_pass http://127.0.0.1:81; } }",
    )
    .has("name = \"frames\"\nby = \"${answer.content-type}\"\npatterns = [{ matches = \"(?i)text/html\", value = \"DENY\" }]")
    .has("answer_headers = { add = { X-Frame-Options = \"${table.frames}\" } }")
    .is_all();
  }

  #[test]
  fn redirects_and_cookies_of_servers_are_repaired() {
    server(
      "location /c { proxy_redirect http://127.0.0.1:81/ /c/; proxy_cookie_path / /c/;
         proxy_cookie_flags ~ secure samesite=lax; proxy_hide_header X-By; proxy_pass http://127.0.0.1:81; }",
    )
    .has(
      r#"{ when = "answer.location ~ '^http://127\\.0\\.0\\.1:81/(.*)$'", answer_headers = { set = { Location = "/c/${1}" } } },"#,
    )
    .has("cookies = { path = \"/c/\", secure = true, same_site = \"Lax\" }")
    .has("answer_headers = { remove = [\"X-By\"] }")
    .is_all();
  }

  #[test]
  fn what_the_gateway_would_have_said_is_never_left_to_the_client() {
    server(
      "location /a { proxy_set_header Host $host; proxy_set_header X-Verified $ssl_client_verify;
         proxy_pass http://127.0.0.1:81; }
       location /b { fastcgi_param SCRIPT_FILENAME /srv$fastcgi_script_name;
         fastcgi_param HTTP_X_VERIFIED $ssl_client_verify; fastcgi_pass 127.0.0.1:9000; }",
    )
    .has("rules = [{ headers = { remove = [\"X-Verified\"] } }]")
    .has("fastcgi = { folder = \"/srv\", params = { HTTP_X_VERIFIED = \"\" } }")
    .says("there is no value for $ssl_client_verify");
  }
}
