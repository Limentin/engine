//! From the locations of a server to its routes.

use crate::content::{Content, Servers};
use crate::import::{Import, Rule};
use crate::locations::{Fits, Site};
use crate::logic::{Logic, quote};
use crate::out::{Entries, Section, Value, entry, table};
use crate::pools::Talk;
use crate::read::Directive;
use crate::rewrite::{At, Phase};
use crate::scope::{Scope, uses_brackets, variables};

/// A route before it is written, in the groups that several routes may share.
#[derive(Default)]
pub struct Route {
  /// Which requests it is for.
  pub head: Entries,
  pub comments: Vec<String>,
  /// About answers. Their place among the rules doesn't matter, only that nothing ends before them.
  pub answers: Vec<Rule>,
  /// Headers for servers.
  pub headers: Vec<Rule>,
  pub rules: Vec<Rule>,
  /// What comes after the headers.
  pub last_rules: Vec<Rule>,
  pub ways: Entries,
  pub has_servers: bool,
  pub is_compressed: bool,
  /// Where requests for its location get to.
  pub location: Option<usize>,
}

impl<'a> Import<'a> {
  /// All routes for the locations of a server.
  pub fn routes(&mut self, site: &mut Site<'a>, server: &Scope<'a>) -> Vec<Route> {
    let mut routes = Vec::new();
    for index in 0..site.locations.len() {
      routes.extend(self.route(site, index, server));
    }
    for (name, rules) in std::mem::take(&mut self.more_routes) {
      routes.push(Route {
        head: vec![entry("name", name)],
        rules,
        ..Route::default()
      });
    }
    // Now it is known who needs a name.
    for (index, location) in site.locations.iter().enumerate() {
      let Some(name) = &location.name else { continue };
      let is_its = |route: &&mut Route| route.location == Some(index);
      if let Some(route) = routes.iter_mut().find(is_its) {
        route.head.push(entry("name", name.as_str()));
      }
    }
    // A location that nobody can come to from outside, and that nobody goes to by its name.
    routes.retain(|route| !route.head.is_empty());
    routes
  }

  fn route(&mut self, site: &mut Site<'a>, index: usize, server: &Scope<'a>) -> Vec<Route> {
    let Some(location) = site.locations.get(index) else {
      return Vec::new();
    };
    let from = location.from;
    if site.is_covered(index) {
      return Vec::new();
    }
    let mut scope = location.scope.clone();
    self.fix(&mut scope);
    scope.set = server.set.clone();
    let mut head = Entries::new();
    let is_first = site.is_first(index);
    match &location.fits {
      Fits::Exact(path) => head.extend([entry("path", path.as_str()), entry("exact", true)]),
      Fits::Start(path) if path == "/" => head.push(entry("path", "/")),
      Fits::Start(path) => head.push(entry("path", format!("{path}*"))),
      Fits::Matching(pattern) if location.parent.is_none() => {
        head.push(entry("matches", pattern.text.as_str()));
        head.extend(
          pattern
            .ahead
            .iter()
            .map(|one| entry("except", one.text.as_str())),
        );
      }
      Fits::Matching(_) | Fits::Named(_) => {}
    }
    let is_inner = location.parent.is_some() && matches!(location.fits, Fits::Matching(_));
    let is_start = matches!(location.fits, Fits::Start(_));
    let is_internal = location.is_internal;
    let mut route = Route {
      comments: vec![format!("{} {}", from.place, from.show())],
      location: Some(index),
      ..Route::default()
    };
    // Regular expressions inside of locations count first, and the gateway has no such thing.
    let before = site.before(index);
    if is_start && ((is_first && site.has_expressions()) || !before.is_empty()) {
      head.push(entry("before_matches", true));
    }
    let mut jumps = Vec::new();
    for other in before {
      let test = site.locations.get(other).and_then(|other| other.test());
      let name = site.name(other);
      jumps.push(Rule::new(
        test.unwrap_or(Logic::Never),
        vec![entry("go_to", name)],
      ));
    }
    if is_inner {
      site.name(index);
    }
    self.fill(site, index, &mut scope, &mut route);
    route.rules.splice(0..0, jumps);
    if is_internal && !head.is_empty() {
      // Clients don't get in, but rules, files and answers do.
      head.push(entry("internal", true));
    }
    route.head = head;
    vec![route]
  }

  /// All rules of a location, and what answers.
  fn fill(&mut self, site: &mut Site<'a>, index: usize, scope: &mut Scope<'a>, route: &mut Route) {
    let mut phase = Phase::default();
    let level = scope.chain.last().copied().unwrap_or_default();
    self.phase(level, &Logic::Always, At::Location, scope, &mut phase);
    route.answers = self.for_clients(scope);
    self.when_inside(&phase, scope, route);
    for one in ["gzip", "brotli", "zstd"]
      .iter()
      .filter_map(|name| scope.last(name))
    {
      route.is_compressed |= one.word(0) == "on";
      self.notes.done(one);
    }
    self.body_limit(scope, route);
    let is_end = phase.rules.last().is_some_and(Rule::is_end);
    let mut content = Content::default();
    if !is_end {
      match self.content(site, index, scope, &phase) {
        Ok(found) => content = found,
        Err(why) => {
          let from = site.locations.get(index).map(|one| one.from);
          let culprit = self.culprit(level).or(from);
          if let Some(one) = culprit {
            self.notes.missing(one, &why);
          }
          content.rules = vec![Rule::always(not_translated())];
        }
      }
      let ask = self.ask(site, scope);
      let access = self.access(scope, ask);
      phase.rules.extend(access);
      self.mirror(site, scope, &mut phase.rules);
    }
    if let Some(servers) = &content.servers {
      let prefix = servers.talk.prefix();
      if servers.talk == Talk::FastCgi {
        route.answers.extend(self.of_answers(prefix, scope, false));
      } else {
        let headers = self.for_servers(prefix, &servers.hosts, scope);
        let fixes = servers.has_own_paths || !headers.keeps_host;
        route.headers = headers.rules;
        route.answers.extend(self.of_answers(prefix, scope, fixes));
        route.has_servers = true;
      }
      phase.rules.extend(self.cache(prefix, scope));
    }
    let errors = self.error_pages(site, index, scope, content.servers.as_ref());
    if let Some(name) = errors.otherwise
      && let Some((_, Value::Table(files))) =
        content.ways.iter_mut().find(|(key, _)| key == "files")
      && files
        .iter()
        .all(|(key, _)| key != "otherwise" && key != "fallback")
    {
      files.push(entry("otherwise", name));
    }
    route.answers.extend(errors.rules);
    let is_free = !route
      .headers
      .iter()
      .chain(&content.rules)
      .any(is_about_path);
    for one in std::mem::take(&mut phase.breaks) {
      let mut rule = one.rule;
      if is_free {
        // Nothing else needs the new path. So the first one can end the rules.
        rule.entries.push(entry("last", true));
        content.rules.push(rule);
      } else {
        let how = "a `rewrite` after it may fit the new path too, and then counts here";
        self.notes.different(one.from, how);
        phase.rules.push(rule);
      }
    }
    if !is_end && let Some(one) = self.lost_check(scope) {
      self.notes.closes(one);
      phase.rules.insert(0, Rule::always(not_translated()));
    }
    route.rules.extend(phase.rules);
    route.last_rules = content.rules;
    route.ways.extend(content.ways);
  }

  /// A check of who may come in, if it isn't translated. Without it, everybody would get in.
  fn lost_check(&self, scope: &Scope<'a>) -> Option<&'a Directive> {
    let refuses = |one: &Directive| one.name == "return" && one.word(0).starts_with(['4', '5']);
    let is_check = |one: &&Directive| match one.name.as_str() {
      "if" => one.inner().iter().any(refuses),
      "auth_request_set" => false,
      name => name.starts_with("auth_") || name.starts_with("access_by_lua"),
    };
    let all = scope.chain.iter().flat_map(|level| level.iter());
    let mut checks = all.clone().filter(is_check);
    checks.find(|one| self.notes.is_missing(one)).or_else(|| {
      let asking = all.filter(|one| one.name == "if" && one.inner().iter().any(refuses));
      let asked = asking.flat_map(|one| one.texts().flat_map(variables));
      self.lost_value(scope, asked.collect())
    })
  }

  /// A line that gives one of these variables a value, if it isn't translated. A check that asks
  /// about them would let everybody in.
  fn lost_value(&self, scope: &Scope<'a>, mut names: Vec<String>) -> Option<&'a Directive> {
    let mut at = 0;
    while let Some(name) = names.get(at).cloned() {
      at += 1;
      let mut found = Vec::new();
      for one in scope.chain.iter().flat_map(|level| level.iter()) {
        let sets = |one: &&Directive| {
          one.name == "set" && one.word(0).trim_start_matches('$') == name.as_str()
        };
        let inner = one.inner().iter().filter(|_| one.name == "if");
        let Some(set) = std::iter::once(one).chain(inner).find(sets) else {
          continue;
        };
        if let Some(lost) = [one, set]
          .into_iter()
          .find(|one| self.notes.is_missing(one))
        {
          return Some(lost);
        }
        found.extend(variables(set.word(1)));
        found.extend(one.texts().filter(|_| one.name == "if").flat_map(variables));
      }
      if let Some(source) = self.sources.get(name.as_str()) {
        let mut lines = source.block.inner().iter();
        if let Some(lost) = lines.find(|line| self.notes.is_missing(line)) {
          return Some(lost);
        }
      }
      found.retain(|name| !names.contains(name));
      names.extend(found);
    }
    None
  }

  /// What is written in an `if` besides `rewrite`, `return` and `set`.
  fn when_inside(&mut self, phase: &Phase<'a>, scope: &mut Scope<'a>, route: &mut Route) {
    for (when, one) in &phase.inside {
      let result = match one.name.as_str() {
        "add_header" => self
          .add_header(one, scope)
          .map(|rules| route.answers.extend(also(when, rules))),
        "expires" => self
          .expires(one, scope)
          .map(|rules| route.answers.extend(also(when, rules))),
        "access_log" if one.word(0) == "off" => {
          self.unlogged.push(when.clone());
          Ok(())
        }
        "proxy_pass" => self.pool_inside(one, when, scope, route),
        "client_max_body_size" | "gzip" | "root" | "proxy_set_header" | "limit_rate" => {
          Err("it counts for a whole route, not for some of its requests".to_owned())
        }
        _ => {
          // Notes say more about it if it is one of those that never have a counterpart.
          continue;
        }
      };
      match result {
        Ok(()) => self.notes.done(one),
        Err(why) => self.notes.missing(one, &why),
      }
    }
  }

  fn pool_inside(
    &mut self,
    one: &'a Directive,
    when: &Logic,
    scope: &Scope<'a>,
    route: &mut Route,
  ) -> Result<(), String> {
    let text = one.word(0);
    let host = text.split_once("://").map_or(text, |(_, rest)| rest);
    if host.contains(['/', '$']) && !host.starts_with("unix:") {
      return Err("in an `if`, only a server without a path can be written".to_owned());
    }
    let wanted = crate::pools::Wanted {
      target: host.to_owned(),
      tls: text.starts_with("https:"),
      talk: Talk::Http,
      more: Vec::new(),
    };
    let pool = self.pool(wanted, one, scope)?;
    route
      .last_rules
      .push(Rule::new(when.clone(), vec![entry("pool", pool)]));
    Ok(())
  }

  fn body_limit(&mut self, scope: &Scope<'a>, route: &mut Route) {
    let Some(one) = scope.last("client_max_body_size") else {
      return;
    };
    match crate::words::size(one.word(0)) {
      Ok(bytes) => {
        self.notes.done(one);
        let all = self.limits.get("max_request_bytes").copied().unwrap_or(0);
        match bytes {
          _ if bytes == all => {}
          // For a route, no number means the one for all.
          0 => route.ways.push(entry("max_request_bytes", u64::MAX >> 1)),
          _ => route.ways.push(entry("max_request_bytes", bytes)),
        }
      }
      Err(why) => self.notes.missing(one, &why),
    }
  }

  /// `auth_request`: which service is asked, and what it says about the client.
  fn ask(&mut self, site: &mut Site<'a>, scope: &mut Scope<'a>) -> Option<Entries> {
    let one = scope
      .last("auth_request")
      .filter(|one| one.word(0) != "off")?;
    let copied = self.asked_values(scope);
    let found = site
      .find(one.word(0))
      .ok_or_else(|| "no location has this path".to_owned());
    let asked = found.and_then(|index| self.servers_for(site, index, one.word(0)));
    match asked {
      Ok((servers, path)) => {
        let mut ask = vec![entry("pool", servers.pool), entry("path", path)];
        if !copied.is_empty() {
          ask.push(entry("copy_headers", copied));
        }
        self.notes.done(one);
        Some(vec![entry("ask", table(ask))])
      }
      Err(why) => {
        self
          .notes
          .missing(one, &format!("nobody gets in here, because {why}"));
        Some(crate::access::forbidden())
      }
    }
  }

  fn mirror(&mut self, site: &mut Site<'a>, scope: &Scope<'a>, rules: &mut Vec<Rule>) {
    let copies = scope.group(&["mirror"]);
    for one in copies.into_iter().filter(|one| one.word(0) != "off") {
      let found = site
        .find(one.word(0))
        .ok_or_else(|| "no location has this path".to_owned());
      match found.and_then(|index| self.servers_for(site, index, one.word(0))) {
        Ok((servers, _)) => {
          rules.push(Rule::always(vec![entry("copy_to", servers.pool)]));
          self.notes.done(one);
        }
        Err(why) => self.notes.missing(one, &why),
      }
    }
  }

  /// The servers for a path inside of the config, and the path that they see.
  pub fn servers_for(
    &mut self,
    site: &mut Site<'a>,
    index: usize,
    path: &str,
  ) -> Result<(Servers, String), String> {
    let location = site
      .locations
      .get(index)
      .ok_or("there is no location for it")?;
    let mut scope = location.scope.clone();
    self.fix(&mut scope);
    let mut phase = Phase::default();
    let level = scope.chain.last().copied().unwrap_or_default();
    self.phase(level, &Logic::Always, At::Location, &mut scope, &mut phase);
    if !phase.rules.is_empty() || !phase.breaks.is_empty() {
      return Err("the location for it has rules of its own".to_owned());
    }
    let content = self.content(site, index, &scope, &phase)?;
    let servers = content
      .servers
      .ok_or("the location for it asks no server")?;
    let mut path = crate::scope::escape(path);
    let has_prefix = content.ways.iter().any(|(key, _)| key == "strip_prefix");
    if has_prefix
      && let Some(Fits::Start(start)) = site.locations.get(index).map(|one| &one.fits)
      && let Some(rest) = path.strip_prefix(start.as_str())
    {
      path = format!("/{}", rest.trim_start_matches('/'));
    }
    for rule in content.rules {
      for (key, value) in rule.entries {
        let Value::Text(to) = value else { continue };
        match key.as_str() {
          "rewrite" if !uses_brackets(&to) => path = to.replace("${and_query}", ""),
          "rewrite" => {
            let inside = site.locations.get(index).and_then(|one| match &one.fits {
              Fits::Start(start) => path.strip_prefix(start.as_str()).map(str::to_owned),
              _ => None,
            });
            path = to.replace("${1}", &inside.ok_or("its path has a variable")?);
          }
          _ => return Err("the location for it has several pools".to_owned()),
        }
      }
    }
    Ok((servers, path))
  }

  /// The line that a note about a whole location is best put to.
  fn culprit(&self, level: &'a [Directive]) -> Option<&'a Directive> {
    let content = [
      "proxy_pass",
      "grpc_pass",
      "fastcgi_pass",
      "uwsgi_pass",
      "scgi_pass",
      "memcached_pass",
      "alias",
      "root",
    ];
    level
      .iter()
      .find(|one| content.contains(&one.name.as_str()))
  }

  /// Variables that are the same for all requests to this place.
  pub fn fix(&mut self, scope: &mut Scope<'a>) {
    let root = scope.last("root").map(|one| one.word(0));
    // `alias` counts for `$document_root` too.
    let root = scope.own("alias").last().map(|one| one.word(0)).or(root);
    scope.fixed.remove("document_root");
    scope.fixed.remove("realpath_root");
    if let Some(root) = root
      && let Ok(root) = self.template(root, scope)
      && !root.contains("${")
    {
      let root = root.replace("$$", "$");
      let root = root.trim_end_matches('/').to_owned();
      scope.fixed.insert("document_root", root.clone());
      scope.fixed.insert("realpath_root", root);
    }
  }
}

fn also(when: &Logic, mut rules: Vec<Rule>) -> Vec<Rule> {
  for rule in &mut rules {
    rule.when = when.clone().and(rule.when.clone());
  }
  rules
}

/// So that nobody takes the answer of a place that isn't translated for a right one.
pub fn not_translated() -> Entries {
  let text = "this part of nginx.conf is not translated\n";
  vec![entry(
    "answer",
    table(vec![entry("status", 501_u16), entry("text", text)]),
  )]
}

/// Puts what all routes have into the virtual server, and what several have into a policy.
pub fn share(routes: &mut [Route]) -> Vec<Rule> {
  let mut shared = Vec::new();
  let is_many = routes.len() > 1;
  let first = routes
    .first()
    .map(|route| route.answers.clone())
    .unwrap_or_default();
  for rule in first {
    if is_many && routes.iter().all(|route| route.answers.contains(&rule)) {
      routes
        .iter_mut()
        .for_each(|route| route.answers.retain(|other| *other != rule));
      shared.push(rule);
    }
  }
  let with_servers = routes.iter().filter(|route| route.has_servers);
  let first = with_servers
    .clone()
    .next()
    .map(|route| route.headers.clone())
    .unwrap_or_default();
  let is_many = with_servers.count() > 1;
  for rule in first {
    let mut asked = routes.iter().filter(|route| route.has_servers);
    if is_many && is_early(&rule) && asked.all(|route| route.headers.contains(&rule)) {
      routes
        .iter_mut()
        .for_each(|route| route.headers.retain(|other| *other != rule));
      shared.push(rule);
    }
  }
  shared
}

/// Whether a header for servers can be set before the other rules run: nothing that they ask about
/// may have changed, and nothing that they find out may be missing.
pub fn is_early(rule: &Rule) -> bool {
  let text = format!("{:?}", rule.entries).to_ascii_lowercase();
  let when = rule.when.when().unwrap_or_default();
  let late = [
    "${path",
    "${query",
    "${with_query",
    "${user}",
    "${header.",
    "${1}",
    "${2}",
  ];
  let mut asked = vec![
    "authorization",
    "cookie",
    "referer",
    "user-agent",
    "origin",
    "accept",
  ];
  if !text.contains("(\"host\", text(\"${host}\"))") {
    asked.push("host");
  }
  let changes = |name: &str| text.contains(&format!("(\"{name}\""));
  let removes = |name: &str| text.contains(&format!("text(\"{name}\")"));
  !late.iter().any(|part| text.contains(part))
    && !when.contains("path")
    && !asked.iter().any(|name| changes(name) || removes(name))
}

/// Whether a rule needs the path, or the query that comes with it.
fn is_about_path(rule: &Rule) -> bool {
  let text = format!("{:?} {:?}", rule.when, rule.entries);
  let about = ["path", "query", "${1}", "${2}", "\"rewrite\""];
  about.iter().any(|part| text.contains(part))
}

/// Rules below each other that only change headers, under the same condition, become one.
pub fn join(rules: Vec<Rule>) -> Vec<Rule> {
  let mut joined: Vec<Rule> = Vec::new();
  for rule in rules {
    let is_change = |rule: &Rule| {
      let mut entries = rule.entries.iter();
      entries
        .all(|(key, _)| ["headers", "answer_headers", "fix_redirects", "cookies"].contains(&&**key))
    };
    match joined.last_mut() {
      Some(last) if last.when == rule.when && is_change(last) && is_change(&rule) => {
        if !merge(&mut last.entries, &rule.entries) {
          joined.push(rule);
        }
      }
      _ => joined.push(rule),
    }
  }
  joined
}

/// Adds the entries to the others, unless one of them is there already.
fn merge(into: &mut Entries, from: &Entries) -> bool {
  let mut new = into.clone();
  for (key, value) in from {
    match (
      new
        .iter_mut()
        .find(|(other, _)| other == key)
        .map(|(_, value)| value),
      value,
    ) {
      (None, value) => new.push((key.clone(), value.clone())),
      (Some(Value::Table(there)), Value::Table(more)) => {
        if !merge(there, more) {
          return false;
        }
      }
      (Some(Value::List(there)), Value::List(more)) => there.extend(more.iter().cloned()),
      (Some(_), _) => return false,
    }
  }
  // Within one rule, headers are taken away first.
  let has = |entries: &Entries, name: &str| match entries.as_slice() {
    [(_, Value::Table(change)), ..] => change.iter().any(|(key, _)| key == name),
    _ => false,
  };
  if has(from, "remove") && (has(into, "set") || has(into, "add")) {
    let names = format!("{into:?}").to_ascii_lowercase();
    let removed = format!("{from:?}").to_ascii_lowercase();
    let mut words = removed.split('"').skip(1).step_by(2);
    if words
      .any(|word| !["headers", "answer_headers", "remove"].contains(&word) && names.contains(word))
    {
      return false;
    }
  }
  *into = new;
  true
}

impl Route {
  /// As it is written, with what it shares taken from policies.
  pub fn section(self, policies: Vec<String>) -> Section {
    let mut entries = self.head;
    entries.extend(self.ways);
    if !policies.is_empty() {
      entries.push(entry("policies", policies));
    }
    let rules = self.answers.into_iter().chain(self.rules);
    let rules = join(rules.chain(self.headers).chain(self.last_rules).collect());
    let rules: Vec<Value> = until_end(rules).iter().map(Rule::value).collect();
    if !rules.is_empty() {
      entries.push(entry("rules", rules));
    }
    Section {
      head: "[[virtual_servers.routes]]".to_owned(),
      comments: self.comments,
      entries,
      children: Vec::new(),
    }
  }
}

/// Nothing after a rule that always ends the request counts, and nothing that never holds.
pub fn until_end(rules: Vec<Rule>) -> Vec<Rule> {
  let mut kept: Vec<Rule> = Vec::new();
  for rule in rules.into_iter().filter(|rule| rule.when != Logic::Never) {
    let is_end = rule.is_end();
    kept.push(rule);
    if is_end {
      break;
    }
  }
  kept
}

/// Paths such as `/api` for `location /api/`, which NGINX sends to the one with a slash.
pub fn without_slash(site: &Site) -> Option<Rule> {
  let mut paths = Vec::new();
  for location in &site.locations {
    let Fits::Start(path) = &location.fits else {
      continue;
    };
    let level = location.scope.chain.last().copied().unwrap_or_default();
    let has_servers = level.iter().any(|one| {
      let passes = [
        "proxy_pass",
        "fastcgi_pass",
        "grpc_pass",
        "uwsgi_pass",
        "scgi_pass",
      ];
      passes.contains(&one.name.as_str())
    });
    let Some(short) = path.strip_suffix('/').filter(|short| !short.is_empty()) else {
      continue;
    };
    let mut others = site.locations.iter();
    let is_taken = others.any(|one| match &one.fits {
      Fits::Exact(other) | Fits::Start(other) => other == short,
      _ => false,
    });
    if has_servers && !is_taken && !location.is_internal {
      paths.push(short.to_owned());
    }
  }
  if paths.is_empty() {
    return None;
  }
  let to = table(vec![
    entry("to", "${path}/${with_query}"),
    entry("status", 301_u16),
  ]);
  let when = match paths.as_slice() {
    [only] => Logic::Test(format!("path == {}", quote(only))),
    many => Logic::one_of("path", many),
  };
  Some(Rule::new(when, vec![entry("redirect", to)]))
}

#[cfg(test)]
mod tests {
  use crate::testing::{http, server};

  const TO: &str = "proxy_set_header Host $host; proxy_pass http://127.0.0.1:81;";

  #[test]
  fn locations_become_routes_of_the_same_kind() {
    server(
      "location /a { return 204; } location = /b { return 204; } location ~ [.]c$ { return 204; }
       location ~* ^/d(?!x). { return 204; } location ^~ /e { return 204; } location /f/ { proxy_pass http://127.0.0.1:81; }",
    )
    .has("path = \"/a*\"\nrules")
    .has("path = \"/b\"\nexact = true")
    .has("matches = \"[.]c$\"")
    .has("matches = \"(?i)^/d.\"\nexcept = \"(?i)^/d(?:x)\"")
    .has("path = \"/e*\"\nbefore_matches = true")
    .has("rules = [{ when = \"path == '/f'\", redirect = { to = \"${path}/${with_query}\", status = 301 } }]")
    .is_all();
  }

  #[test]
  fn expressions_inside_of_locations_come_first() {
    server(
      "location /a { location ~ [.]b$ { return 201; } return 204; }
       location /c { location /c { return 205; } }",
    )
    .has(
      "path = \"/a*\"
       before_matches = true
       rules = [
         { when = \"path ~ '[.]b$'\", go_to = \"b\" },
         { answer = { status = 204 } },
       ]",
    )
    .has("name = \"b\"\nrules = [{ answer = { status = 201 } }]")
    .has("path = \"/c*\"\nrules = [{ answer = { status = 205 } }]");
  }

  #[test]
  fn nobody_gets_into_an_internal_location() {
    server(&format!(
      "location /a {{ rewrite ^ /in/x last; }}
       location /in/ {{ internal; root /srv; }}
       location /b {{ auth_request /auth; auth_request_set $who $upstream_http_x_user; proxy_set_header X-User $who; {TO} }}
       location = /auth {{ internal; proxy_pass http://127.0.0.1:82/check; }}
       location /c {{ mirror /copy; {TO} }}
       location = /copy {{ internal; proxy_pass http://127.0.0.1:83$request_uri; }}"
    ))
    .has("rules = [{ go_to = \"/in/x\" }]")
    .has("path = \"/in/*\"\ninternal = true\nfiles = { folder = \"/srv\", charset = \"\" }")
    .has("rules = [{ when = \"answer.x-accel-redirect\", go_to = \"${answer.x-accel-redirect}\" }]")
    .has("{ ask = { pool = \"127-0-0-1-82\", path = \"/check\", copy_headers = [\"X-User\"] } },")
    .has("{ copy_to = \"127-0-0-1-83\" },")
    .is_all();
  }

  #[test]
  fn a_place_whose_check_is_lost_is_closed() {
    let closed =
      "answer = { status = 501, text = \"this part of nginx.conf is not translated\\n\" }";
    for check in [
      "secure_link $arg_a; if ($secure_link = \"\") { return 403; }",
      "auth_jwt \"a\";",
      "access_by_lua_block { return 1 }",
    ] {
      let inside = server(&format!(
        "location /a {{ {check} root /srv; }} location /b {{ root /srv; }}"
      ));
      inside
        .has(&format!("rules = [{{ {closed} }}]"))
        .has("path = \"/b*\"\nfiles = { folder = \"/srv\", charset = \"\" }")
        .says("Without this check, nobody gets in");
      let above = server(&format!("{check} location /b {{ root /srv; }}"));
      above.has(&format!("rules = [{{ {closed} }}]"));
    }
    server("location /a { if ($strange) { rewrite ^ /b; } root /srv; }").has_not("501");
  }

  #[test]
  fn scripts_that_only_the_server_starts_are_internal() {
    server(
      "root /srv/public;
       location / { try_files $uri /index.php$is_args$args; }
       location ~ ^/index\\.php(/|$) { fastcgi_pass 127.0.0.1:9000; internal; }
       location ~ \\.php$ { return 404; }",
    )
    .has("otherwise = \"/index.php${with_query}\"")
    .has("matches = '^/index\\.php(/|$)'\ninternal = true\npool = \"127-0-0-1-9000\"")
    .has_not("x-accel-redirect")
    .is_all();
  }

  #[test]
  fn what_routes_share_is_written_once() {
    let same = "proxy_set_header X-A a; proxy_set_header X-B b;";
    server(&format!(
      "location /a {{ {same} {TO} }} location /b {{ {same} {TO} }}"
    ))
    .has("rules = [{ headers = { set = { X-A = \"a\", X-B = \"b\" } } }]")
    .is_all();
  }

  #[test]
  fn a_place_is_closed_when_a_value_that_its_check_needs_is_lost() {
    let closed =
      "answer = { status = 501, text = \"this part of nginx.conf is not translated\\n\" }";
    let bad = "if ($http_user_agent ~ '(?<=x)y')";
    for lost in [
      format!("set $bad 0; {bad} {{ set $bad 1; }}"),
      format!("set $a 0; {bad} {{ set $a 1; }} set $bad $a;"),
      format!("set $a 0; {bad} {{ set $a 1; }} if ($a) {{ set $bad 1; }}"),
    ] {
      server(&format!(
        "location /a {{ {lost} if ($bad) {{ return 403; }} {TO} }}"
      ))
      .has(&format!("rules = [{{ {closed} }}]"))
      .says("Without this check, nobody gets in");
    }
    let map = |line: &str| {
      http(&format!(
        "map $http_user_agent $bad {{ default 0; {line} 1; }}
         server {{ if ($bad) {{ return 403; }} location /a {{ {TO} }} }}"
      ))
    };
    map("'~(?<=x)y'").has(&format!("rules = [{{ {closed} }}]"));
    map("'~xy'").has_not("501").is_all();
  }
}
