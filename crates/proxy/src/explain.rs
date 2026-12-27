//! What would become of a request, step by step, without sending it anywhere.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use http::request::Parts;
use http::uri::Uri;
use http::{HeaderMap, Method, Request, header};
use limentin_base::Name;
use limentin_client::{TlsFacts, resolve};
use limentin_config::{
  Action, AnswerBody, Condition, Field, FilterMode, GoTo, HeaderChange, HostPattern, Moment,
  Protocol, Route, Rule, Template, VirtualServer,
};
use limentin_expression::{Facts, Found};
use limentin_request::{clean_path, merge_slashes};

use crate::facts::Known;
use crate::filter::imagine;
use crate::forward::Ends;
use crate::jump::MOST_JUMPS;
use crate::listen::Held;
use crate::snapshot::Snapshot;

/// A request that somebody thinks of.
pub struct Question {
  pub method: Method,
  pub url: Uri,
  pub headers: HeaderMap,
  /// Without it: this computer.
  pub client: Option<IpAddr>,
}

/// # Errors
/// When the question makes no sense, not when the request would fail.
pub fn explain(snapshot: &Arc<Snapshot>, question: Question) -> Result<Vec<String>, String> {
  let explain_stream = |question: &Question, protocol| {
    limentin_streams::explain(&**snapshot, &question.url, question.client, protocol)
  };
  let is_tls = match question.url.scheme_str() {
    Some("https") => true,
    Some("http") => false,
    Some("tcp") => return explain_stream(&question, Protocol::Tcp),
    Some("udp") => return explain_stream(&question, Protocol::Udp),
    Some("dns") => {
      return limentin_streams::explain_dns(&**snapshot, &question.url, question.client);
    }
    _ => {
      let text = "write the whole address, such as https://example.com/path, tcp://db.test:5432 or \
                  dns://127.0.0.1:53/www.example.com?type=AAAA";
      return Err(text.to_owned());
    }
  };
  let host = question.url.authority().ok_or("the address has no host")?;
  let port = host.port_u16().unwrap_or(if is_tls { 443 } else { 80 });
  let mut lines = Vec::new();
  let listeners = &snapshot.config.listeners;
  let same_kind = |tls: bool| tls == is_tls;
  let at_port = listeners
    .iter()
    .find(|listener| listener.address.port() == port);
  let listener = at_port
    .or_else(|| {
      listeners
        .iter()
        .find(|listener| same_kind(listener.tls.is_some()))
    })
    .ok_or("the gateway has no address for this scheme")?;
  if at_port.is_none() {
    lines.push(format!(
      "nothing listens on port {port}, so this is about {}",
      listener.address
    ));
  }
  let client = question.client.unwrap_or(Ipv4Addr::LOCALHOST.into());
  let ends = Ends {
    listen: listener.address,
    local: listener.address,
    client: SocketAddr::new(client, 0),
    private_link: None,
    tls: listener
      .tls
      .as_ref()
      .map(|_| TlsFacts::imagined(host.host())),
    alt_svc: None,
    outdated: None,
    held: Arc::new(Held::nothing()),
  };
  let parts = parts(&question)?;
  let client = resolve(client, &parts.headers, &snapshot.config.trusted_proxies);
  let mut known = Known::new(Arc::clone(snapshot), Arc::new(ends), &parts, &client);
  known.is_question = true;
  match limentin_request::read(&parts) {
    Ok(target) => {
      known.host = target.host;
      known.sent_path.clone_from(&target.path);
      known.path = target.path;
    }
    Err(refusal) => {
      lines.push(format!("status 400: {refusal}"));
      return Ok(lines);
    }
  }
  if known.path != question.url.path() {
    lines.push(format!("the rules see the path {}", known.path));
  }
  let servers = &snapshot.config.virtual_servers;
  let server = limentin_rules::select_virtual_server(servers, listener.address, &known.host);
  let Some(server) = server else {
    let text = format!(
      "no virtual server on {} has the host {}",
      listener.address, known.host
    );
    lines.extend([text, "status 404".to_owned()]);
    return Ok(lines);
  };
  lines.push(format!(
    "virtual server {} takes it, {}",
    server.name,
    why(server, &known.host)
  ));
  known.virtual_server = Some(server.name.clone());
  let mut story = Story {
    known,
    lines,
    pool: None,
    is_rewritten: false,
    goes_to: None,
    filter: None,
    uri: parts.uri.to_string(),
  };
  story.tell(server);
  Ok(story.lines)
}

fn parts(question: &Question) -> Result<Parts, String> {
  let host = question.url.authority().map_or("", |host| host.as_str());
  let path = question
    .url
    .path_and_query()
    .map_or("/", |path| path.as_str());
  let request = Request::builder().method(&question.method).uri(path);
  let request = request.body(()).map_err(|error| error.to_string())?;
  let (mut parts, ()) = request.into_parts();
  parts.headers.clone_from(&question.headers);
  if !parts.headers.contains_key(header::HOST) {
    let host = host.parse().map_err(|_| "the host can't be in a header")?;
    parts.headers.insert(header::HOST, host);
  }
  Ok(parts)
}

fn why(server: &VirtualServer, host: &str) -> String {
  if server.hosts.is_empty() {
    return "because it takes every host that no other one names".to_owned();
  }
  let is_exact =
    |pattern: &HostPattern| matches!(pattern, HostPattern::Exact(name) if name == host);
  if server.hosts.iter().any(is_exact) {
    return format!("because it names {host}");
  }
  let mut below: Vec<&String> = server
    .hosts
    .iter()
    .filter_map(|pattern| match pattern {
      HostPattern::Below(end) if host.ends_with(end.as_str()) => Some(end),
      _ => None,
    })
    .collect();
  below.sort_by_key(|end| end.len());
  match below.last() {
    Some(end) => format!("because of *{end}"),
    None => "because it is the default on this address".to_owned(),
  }
}

struct Story {
  known: Known,
  lines: Vec<String>,
  pool: Option<String>,
  is_rewritten: bool,
  /// The name of the next route. Without one, the path decides.
  goes_to: Option<Name>,
  filter: Option<(Name, Option<FilterMode>)>,
  /// The path and the query, as they were sent.
  uri: String,
}

enum After {
  MoreRules,
  Backend,
  Answered,
  Jump,
}

impl Story {
  fn say(&mut self, line: impl Into<String>) {
    self.lines.push(line.into());
  }

  fn tell(&mut self, server: &VirtualServer) {
    let route = match self.run(&server.rules) {
      After::Answered => None,
      After::Backend => self.tell_routes(server, false),
      After::MoreRules | After::Jump => self.tell_routes(server, true),
    };
    let rules = server
      .rules
      .iter()
      .chain(route.into_iter().flat_map(|route| &route.rules));
    let later = rules.filter(|rule| rule.moment == Moment::Answer);
    for rule in later {
      let when = rule.when.as_ref().map_or("always", Condition::text);
      let actions: Vec<String> = rule
        .actions
        .iter()
        .map(|action| self.name(action))
        .collect();
      self.say(format!(
        "once there is an answer, {} may {}: {when}",
        rule.place,
        actions.join(", ")
      ));
    }
  }

  /// Returns the route that has the last word.
  fn tell_routes<'a>(&mut self, server: &'a VirtualServer, has_rules: bool) -> Option<&'a Route> {
    let pool = self.pool.clone();
    let mut was_rewritten = false;
    for _ in 0..=MOST_JUMPS {
      let name = self.goes_to.take();
      let path = &self.known.path;
      let Some(route) = limentin_rules::find_route(server, name.as_ref(), path) else {
        self.say(format!("no route takes the path {path}: status 404"));
        return None;
      };
      was_rewritten |= std::mem::take(&mut self.is_rewritten);
      if route.internal && name.is_none() && !was_rewritten {
        self.say(format!(
          "route {} is not for clients: status 404",
          route.path
        ));
        return None;
      }
      self.say(format!("route {} takes the path {path}", route.path));
      self.known.route = Some(route.path.clone());
      let after = if has_rules {
        self.run(&route.rules)
      } else {
        After::Backend
      };
      match after {
        After::Answered => return Some(route),
        After::Jump => {}
        After::MoreRules | After::Backend => {
          if self.is_filtered() {
            return Some(route);
          }
          let files = route.files.as_ref().filter(|_| self.pool.is_none());
          if let Some(files) = files {
            let folder = files.folder.display();
            self.say(format!("a file in {folder} is the answer, if one is there"));
          }
          match files.and_then(|files| files.otherwise.as_ref()) {
            Some(to) => {
              self.say("if none is there:");
              if !self.go_to(to, &Found::default()) {
                return Some(route);
              }
            }
            None => {
              self.send(route, was_rewritten);
              return Some(route);
            }
          }
        }
      }
      self.pool.clone_from(&pool);
    }
    self.say("this goes around in a circle: status 500");
    None
  }

  fn send(&mut self, route: &Route, was_rewritten: bool) {
    let known = &self.known;
    let path = if route.strip_prefix && !self.is_rewritten {
      let path = limentin_rules::path_for_backend(route, &known.path, known.query.as_deref());
      path.map_or_else(|| "?".to_owned(), |path| path.to_string())
    } else {
      match &known.query {
        Some(query) => format!("{}?{query}", known.path),
        None => known.path.clone(),
      }
    };
    let how = match (route.strip_prefix && !self.is_rewritten, was_rewritten) {
      (true, _) => format!(" (without {} in front)", route.prefix()),
      _ => String::new(),
    };
    let pool = self.pool.clone();
    let pool = pool.or_else(|| route.pool.as_ref().map(ToString::to_string));
    let Some(name) = pool else {
      return self.say("nothing is left to do: status 404");
    };
    self.say(format!(
      "pool {name} gets {} {path}{how}",
      self.known.method
    ));
    let snapshot = Arc::clone(&self.known.snapshot);
    if let Some((_, pool)) = snapshot
      .pools
      .all()
      .find(|(other, _)| other.as_str() == name)
    {
      let missing = pool.status().missing();
      self
        .lines
        .extend(missing.into_iter().map(|line| format!("  {line}")));
    }
  }

  /// Asks the filter for attacks. Returns whether it refuses the request.
  fn is_filtered(&mut self) -> bool {
    let Some((name, mode)) = self.filter.take() else {
      return false;
    };
    let snapshot = Arc::clone(&self.known.snapshot);
    let Some(part) = snapshot.waf.filters.get(&name) else {
      return false;
    };
    let mode = mode.unwrap_or(part.it.config().mode);
    let check = imagine(&self.known, &self.uri, &part.it, mode);
    if check.findings.is_empty() {
      self.say(format!("filter {name} finds nothing, without a body"));
    }
    for one in &check.findings {
      let place = if one.place.is_empty() {
        "it"
      } else {
        &one.place
      };
      self.say(format!(
        "filter {name}: rule {} finds in {place}: {}",
        one.rule, one.reason
      ));
    }
    let Some(status) = check.status else {
      return false;
    };
    let is_refused = mode == FilterMode::Block;
    let how = if is_refused {
      "refuses it"
    } else {
      "would refuse it, but only watches"
    };
    self.say(format!("filter {name} {how}: status {status}"));
    is_refused
  }

  fn run(&mut self, rules: &[Rule]) -> After {
    for rule in rules.iter().filter(|rule| rule.moment != Moment::Answer) {
      let mut found = Found::default();
      match &rule.when {
        None => self.say(format!("{}: always", rule.place)),
        Some(when) => {
          let is_known = when.holds_without_body(&self.known).is_some();
          let holds = when.holds(&self.known, &mut found);
          let answer = match (is_known, holds) {
            (false, _) => "it depends on the body",
            (true, true) => "yes",
            (true, false) => "no",
          };
          self.say(format!("{}: {answer}: {}", rule.place, when.text()));
          self.say_values(when);
          if !is_known || !holds {
            continue;
          }
        }
      }
      for action in &rule.actions {
        let text = self.name(action);
        self.say(format!("    {text}"));
        if self.act(action, &found) {
          return After::Answered;
        }
      }
      if rule.jump().is_some() {
        return After::Jump;
      }
      if rule.last {
        self.say("    no other rule");
        return After::Backend;
      }
    }
    After::MoreRules
  }

  /// What the condition looked at.
  fn say_values(&mut self, when: &Condition) {
    let mut said: Vec<String> = Vec::new();
    for field in when.fields().filter(|field| self.is_known(field)) {
      let value = self.known.get(field);
      let value = value.map_or_else(|| "nothing".to_owned(), |value| format!("{value:?}"));
      let line = format!("    {} is {value}", field.name());
      if !said.contains(&line) {
        said.push(line);
      }
    }
    self.lines.extend(said);
  }

  /// Returns whether the request can go on there.
  fn go_to(&mut self, to: &GoTo, found: &Found) -> bool {
    match to {
      GoTo::Route(name) => {
        self.say(format!("    it goes on at route {name}"));
        self.goes_to = Some(name.clone());
        true
      }
      GoTo::Path(path) => self.rewrite(path, found),
    }
  }

  fn rewrite(&mut self, to: &Template, found: &Found) -> bool {
    let filled = to.fill(&self.known, found).into_owned();
    let (path, query) = match filled.split_once('?') {
      Some((path, query)) => (path, Some(query)),
      None => (filled.as_str(), None),
    };
    let Ok(path) = clean_path(path) else {
      self.say(format!("    {filled:?} is not a valid path: status 400"));
      return false;
    };
    self.known.path = merge_slashes(&path);
    if let Some(query) = query {
      self.known.query = Some(query.to_owned()).filter(|query| !query.is_empty());
    }
    self.is_rewritten = true;
    self.say(format!("    the path is now {}", self.known.path));
    true
  }

  /// Does what only changes the story. Returns whether the request is over.
  fn act(&mut self, action: &Action, found: &Found) -> bool {
    match action {
      Action::GoTo(to) => !self.go_to(to, found),
      Action::Refuse => {
        self.say("the client gets no answer at all");
        true
      }
      Action::Rewrite(to) => !self.rewrite(to, found),
      Action::Filter(choice) => {
        self.filter.clone_from(choice);
        false
      }
      Action::Pool(pool) => {
        self.pool = Some(pool.to_string());
        false
      }
      Action::Redirect(to, status) => {
        let to = to.fill(&self.known, found).into_owned();
        self.say(format!(
          "the gateway answers with status {} to {to}",
          status.as_u16()
        ));
        true
      }
      Action::Answer(answer) => {
        let status = answer.status.unwrap_or_default().as_u16();
        self.say(format!("the gateway answers with status {status}"));
        true
      }
      Action::Fetch(fetch) => {
        let path = fetch.path.fill(&self.known, found).into_owned();
        self.say(format!(
          "the answer comes from pool {}: GET {path}",
          fetch.pool
        ));
        true
      }
      _ => false,
    }
  }

  fn name(&self, action: &Action) -> String {
    let change = |change: &HeaderChange, of: &str| match change {
      HeaderChange::Set(name, value) => {
        format!("set the {of} header {name} to {}", self.show(value))
      }
      HeaderChange::Add(name, value) => format!("add the {of} header {name}: {}", self.show(value)),
      HeaderChange::Remove(name) => format!("remove the {of} header {name}"),
    };
    match action {
      Action::Limit(name) => format!("count it for limiter {name}, which may refuse it"),
      Action::Password(password) => {
        format!(
          "ask for a name and a password of {}",
          password.file.display()
        )
      }
      Action::Ask(ask) => {
        format!(
          "ask pool {} at {} whether it may pass",
          ask.pool,
          ask.path.text()
        )
      }
      Action::Cors(_) => "tell browsers which websites may read the answer".to_owned(),
      Action::Csrf(_) => "refuse what another website sends".to_owned(),
      Action::Token(name) => format!("let it pass only with a token that is good for {name}"),
      Action::SignIn(name, false) => format!("ask people to sign in at {name}"),
      Action::SignIn(name, true) => format!("look who signed in at {name}, if anybody did"),
      Action::ApiKey(name) => format!("let it pass only with a key of {name}"),
      Action::SignedLink(_) => "let it pass only with a signed link".to_owned(),
      Action::Credentials(name) => format!("show the credentials {name} to the backend"),
      Action::SecurityHeaders(_) => "add the usual headers for security".to_owned(),
      Action::Bots(name) => format!("let in people, and the bots of {name}"),
      Action::Filter(None) => "look for no attacks".to_owned(),
      Action::Filter(Some((name, _))) => format!("look for attacks with filter {name}"),
      Action::Refuse => "close it without a word".to_owned(),
      Action::GoTo(GoTo::Route(name)) => format!("go on at route {name}"),
      Action::GoTo(GoTo::Path(path)) => format!("go on at the route for {}", path.text()),
      Action::Count(name) => format!("count it in counter {name}"),
      Action::Header(one) => change(one, "request"),
      Action::AnswerHeader(one) => change(one, "answer"),
      Action::Rewrite(to) => format!("rewrite the path to {}", to.text()),
      Action::Pool(pool) => format!("choose pool {pool}"),
      Action::Cache(caching) => format!("look for the answer in cache {}", caching.cache),
      Action::Plugin(name) => format!("let plugin {name} look, which may change or answer it"),
      Action::Timeouts(timeouts) => {
        let limit = |what: &str, time: Option<std::time::Duration>| {
          time.map(|time| format!("{} ms {what}", time.as_millis()))
        };
        let answer = limit("for the answer", timeouts.answer);
        let one_try = limit("for each server", timeouts.one_try);
        let all: Vec<String> = answer.into_iter().chain(one_try).collect();
        format!("wait at most {}", all.join(" and "))
      }
      Action::CopyTo(copy) => {
        let percent = f64::from(copy.share.0) / 100.0;
        format!("send a copy to pool {} ({percent} %)", copy.pool)
      }
      Action::Fault(fault) => {
        let percent = f64::from(fault.share.0) / 100.0;
        format!("cause a fault on purpose ({percent} %)")
      }
      Action::FixRedirects => "fix redirects of the backend".to_owned(),
      Action::Cookies(_) => "change the cookies of the backend".to_owned(),
      Action::Redirect(to, status) => format!("redirect ({}) to {}", status.as_u16(), to.text()),
      Action::Answer(answer) => {
        let status = answer.status.map(|status| status.as_u16().to_string());
        let status = status.as_deref().unwrap_or("of before");
        match &answer.body {
          AnswerBody::Text(_) => format!("answer with status {status}"),
          AnswerBody::File(file) => format!("answer with status {status} and {}", file.display()),
        }
      }
      Action::Fetch(fetch) => format!("fetch {} from pool {}", fetch.path.text(), fetch.pool),
    }
  }

  /// Whether it doesn't need the answer.
  fn is_known(&self, field: &Field) -> bool {
    let looks_up = match field {
      Field::Table(name) => {
        let mut tables = self.known.snapshot.config.tables.iter();
        tables.find(|table| table.name == *name)
      }
      _ => None,
    };
    looks_up.map_or(field.moment(), |table| table.by.moment()) == Moment::Request
  }

  /// A template with its value, if that is known already.
  fn show(&self, template: &Template) -> String {
    let mut fields = template.fields();
    if fields.any(|field| !self.is_known(field)) || template.uses_found() {
      return template.text().to_owned();
    }
    format!("{:?}", template.fill(&self.known, &Found::default()))
  }
}
