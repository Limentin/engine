//! What the rules of the config do with a request in the lane, and with its answer. `Plan` lets only
//! requests in whose rules are all known here.

use std::borrow::Cow;
use std::sync::LazyLock;
use std::time::Instant;

use http::{HeaderName, HeaderValue, StatusCode, header};
use limentin_base::{Name, QuietLog};
use limentin_config::{
  Action, Answer, AnswerBody, HeaderChange, Moment, Rule, SecurityHeaders, Template, VirtualServer,
};
use limentin_expression::Found;
use limentin_http::{ChangeFields, fix_location};
use limentin_limits::{Pass, Refused};
use limentin_request::{clean_path, merge_slashes};
use limentin_upstream::{Server, Taken};

use crate::answer::{Head, take_out};
use crate::facts::{Known, find};
use crate::head::Left;

static DRY_RUNS: LazyLock<QuietLog> = LazyLock::new(QuietLog::default);
static LEFT_OUT: LazyLock<QuietLog> = LazyLock::new(QuietLog::default);

/// An answer of the gateway itself.
pub struct Own {
  pub status: StatusCode,
  pub headers: Vec<(HeaderName, HeaderValue)>,
  pub body: String,
  /// The client gets nothing at all.
  pub is_silence: bool,
  /// Whatever follows a request that we don't understand isn't read as another request.
  pub is_last: bool,
}

impl Own {
  fn new(status: StatusCode, body: String) -> Self {
    Self {
      status,
      headers: Vec::new(),
      body,
      is_silence: false,
      is_last: false,
    }
  }

  /// Why the client doesn't get what it wants.
  pub fn failure(status: StatusCode, text: &str) -> Self {
    let kind = HeaderValue::from_static("text/plain; charset=utf-8");
    let mut own = Self::new(status, format!("{text}\n"));
    own.headers.push((header::CONTENT_TYPE, kind));
    own.is_last = status == StatusCode::BAD_REQUEST;
    own
  }

  fn bad_request(text: &str) -> Self {
    Self::failure(StatusCode::BAD_REQUEST, text)
  }

  fn silence() -> Self {
    // NGINX has made this number known.
    let status = StatusCode::from_u16(444).unwrap_or(StatusCode::FORBIDDEN);
    Self {
      is_silence: true,
      ..Self::new(status, String::new())
    }
  }
}

/// What the rules have made of a request so far.
pub struct Visit<'a> {
  pub known: Known<'a>,
  /// Headers of the client that the server doesn't get, and those that it gets on top.
  pub left: Left,
  pub own: Vec<(HeaderName, Cow<'a, str>)>,
  /// Instead of the pool of the route.
  pub pool: Option<&'a Name>,
  pub is_rewritten: bool,
  for_answer: Vec<(&'a Action, Found)>,
  /// They last until the answer is through.
  passes: Vec<Pass>,
}

/// What comes after some rules.
pub enum Next {
  MoreRules,
  /// To the server, without any other rule.
  Server,
}

impl<'a> Visit<'a> {
  pub fn new(known: Known<'a>) -> Self {
    Self {
      known,
      left: Left::default(),
      own: Vec::new(),
      pool: None,
      is_rewritten: false,
      for_answer: Vec::new(),
      passes: Vec::new(),
    }
  }

  /// Runs the rules that don't wait for the answer.
  ///
  /// # Errors
  /// With the answer, when a rule has one.
  pub fn run(&mut self, rules: &'a [Rule]) -> Result<Next, Own> {
    for rule in rules.iter().filter(|rule| rule.moment != Moment::Answer) {
      let mut found = Found::default();
      if let Some(when) = &rule.when
        && !when.holds(&self.known, &mut found)
      {
        continue;
      }
      for action in &rule.actions {
        self.act(action, &found)?;
      }
      if rule.last {
        return Ok(Next::Server);
      }
    }
    Ok(Next::MoreRules)
  }

  fn act(&mut self, action: &'a Action, found: &Found) -> Result<(), Own> {
    match action {
      Action::Limit(name) => self.limit(name),
      Action::Count(name) => {
        self.known.rooms.count(name, &self.known);
        Ok(())
      }
      Action::Refuse => Err(Own::silence()),
      Action::Header(change) => self.change_header(change, found),
      Action::Rewrite(to) => self.rewrite(to, found),
      Action::Pool(pool) => {
        self.pool = Some(pool);
        Ok(())
      }
      Action::Redirect(to, status) => {
        let to = to.fill(&self.known, found);
        let location = HeaderValue::from_str(&to);
        let location =
          location.map_err(|_| self.refuse(Own::bad_request("there is no such place to go to")))?;
        let mut own = Own::new(*status, String::new());
        own.headers.push((header::LOCATION, location));
        Err(own)
      }
      Action::Answer(answer) => Err(self.own_answer(answer, found)),
      // The others are about the answer.
      _ => {
        self.for_answer.push((action, found.clone()));
        Ok(())
      }
    }
  }

  /// Remembers why the client doesn't get what it wants.
  pub fn refuse(&mut self, own: Own) -> Own {
    self.known.refusal = Some(own.body.trim_end().to_owned());
    own
  }

  fn own_answer(&self, answer: &Answer, found: &Found) -> Own {
    let text = match &answer.body {
      AnswerBody::Text(text) => text.fill(&self.known, found).into_owned(),
      AnswerBody::File(_) => String::new(),
    };
    let mut own = Own::new(answer.status.unwrap_or_default(), text);
    if own.status != StatusCode::NO_CONTENT {
      let kind = answer.content_type.clone();
      own.headers.push((header::CONTENT_TYPE, kind));
    }
    own
  }

  fn limit(&mut self, name: &Name) -> Result<(), Own> {
    let limiters = self.known.rooms.limiters();
    let Some(by) = limiters.key(name) else {
      return Ok(());
    };
    let key = self.known.key(by);
    let Some((result, pass)) = limiters.enter(name, &key, Instant::now()) else {
      return Ok(());
    };
    match result {
      Err(Refused {
        status,
        again_in,
        dry_run: false,
      }) => {
        let mut own = Own::failure(status, "too many requests");
        if let Some(again_in) = again_in {
          let seconds = HeaderValue::from(again_in.as_secs() + 1);
          own.headers.push((header::RETRY_AFTER, seconds));
        }
        return Err(self.refuse(own));
      }
      Err(_) => DRY_RUNS.log(&format!("limiter {name} would refuse {key:?}")),
      Ok(()) => {}
    }
    self.passes.push(pass);
    Ok(())
  }

  fn change_header(&mut self, change: &HeaderChange, found: &Found) -> Result<(), Own> {
    let value = change.value();
    let value = value.map(|value| value.fill(&self.known, found).into_owned());
    // An empty value means no header.
    let value = value.filter(|value| !value.is_empty());
    let is_valid = |value: &String| HeaderValue::from_str(value).is_ok();
    if !value.as_ref().is_none_or(is_valid) {
      return Err(self.refuse(Own::bad_request("a header would not be valid")));
    }
    match change {
      HeaderChange::Set(name, _) | HeaderChange::Remove(name) => {
        take_out(self.known.headers, &mut self.left, name);
        self.own.retain(|(other, _)| other != name);
        self.add(name, value);
      }
      HeaderChange::Add(name, _) => self.add(name, value),
    }
    Ok(())
  }

  fn add(&mut self, name: &HeaderName, value: Option<String>) {
    let value = value.map(|value| (name.clone(), Cow::Owned(value)));
    self.own.extend(value);
  }

  fn rewrite(&mut self, to: &Template, found: &Found) -> Result<(), Own> {
    let (path, query) = {
      let filled = to.fill(&self.known, found);
      // Only a `?` of the config starts a query. One from the client has to be encoded.
      let parts = match filled.split_once('?') {
        Some((path, query)) if to.has_query() => Some((path, Some(query))),
        Some(_) => None,
        None => Some((&*filled, None)),
      };
      let parts = parts.and_then(|(path, query)| Some((clean_path(path).ok()?, query)));
      let parts = parts.map(|(path, query)| {
        let query = query.filter(|query| !query.is_empty());
        (merge_slashes(&path), query.map(str::to_owned))
      });
      parts.filter(|(path, query)| join(path, query.as_deref()).is_some())
    }
    .ok_or_else(|| self.refuse(Own::bad_request("the path is not valid")))?;
    self.known.path = Cow::Owned(path);
    // The one of the client stays, unless the rule has its own.
    if to.has_query() {
      self.known.query = query.map(Cow::Owned);
    }
    self.is_rewritten = true;
    Ok(())
  }

  /// Runs the rules about the answer, those of `lists` and those that earlier rules left for it.
  /// `prefix` is what the gateway took off the path.
  pub fn finish(
    &mut self,
    lists: [&'a [Rule]; 2],
    prefix: &str,
    server: Option<&Taken>,
    head: &mut Head<'_>,
  ) {
    let mut rules = lists.into_iter().flatten();
    if self.for_answer.is_empty() && !rules.any(|rule| rule.moment == Moment::Answer) {
      return;
    }
    self.known.status = Some(head.status);
    let mut changes = std::mem::take(&mut self.for_answer);
    let rules = lists.into_iter().flatten();
    for rule in rules.filter(|rule| rule.moment == Moment::Answer) {
      let mut found = Found::default();
      if let Some(when) = &rule.when
        && !when.holds(&self.known, &mut found)
      {
        continue;
      }
      for action in &rule.actions {
        match action {
          Action::Count(name) => self.known.rooms.count(name, &self.known),
          other => changes.push((other, found.clone())),
        }
      }
    }
    let mut is_fixed = false;
    for (action, found) in &changes {
      match action {
        // The second time would put the prefix in front again.
        Action::FixRedirects if is_fixed => {}
        Action::FixRedirects => {
          is_fixed = true;
          if let Some(server) = server {
            self.fix_redirect(server.server(), prefix, head);
          }
        }
        Action::SecurityHeaders(rules) => add_security(rules, self.known.scheme, head),
        Action::AnswerHeader(change) => self.change_answer(change, found, head),
        _ => {}
      }
    }
  }

  fn fix_redirect(&self, server: Server<'_>, prefix: &str, head: &mut Head<'_>) {
    let address = server.address.to_string();
    let named = match server.address.ip() {
      Some(address) => format!("{}:{}", server.host, address.port()),
      None => server.host.to_owned(),
    };
    let asked = find(self.known.headers, "host").and_then(|host| std::str::from_utf8(host).ok());
    let names: Vec<&str> = [named.as_str(), &address]
      .into_iter()
      .chain(asked)
      .collect();
    let fixed = head
      .location()
      .and_then(|location| fix_location(location, &names, prefix));
    if let Some(fixed) = fixed.and_then(|fixed| HeaderValue::from_str(&fixed).ok()) {
      head.take_out(&header::LOCATION);
      head.add(&header::LOCATION, fixed);
    }
  }

  fn change_answer(&self, change: &HeaderChange, found: &Found, head: &mut Head<'_>) {
    let value = change.value().map(|value| value.fill(&self.known, found));
    // An empty value means no header.
    let value = value.filter(|value| !value.is_empty());
    let Ok(value) = value.map(|value| HeaderValue::from_str(&value)).transpose() else {
      LEFT_OUT.log("an answer goes without a header, because its value is not valid");
      return;
    };
    let (HeaderChange::Set(name, _) | HeaderChange::Add(name, _) | HeaderChange::Remove(name)) =
      change;
    if !matches!(change, HeaderChange::Add(..)) {
      head.take_out(name);
    }
    if let Some(value) = value {
      head.add(name, value);
    }
  }
}

fn add_security(rules: &SecurityHeaders, scheme: &str, head: &mut Head<'_>) {
  for (name, value) in &rules.always {
    if !head.has(name) {
      head.add(name, value.clone());
    }
  }
  let name = &header::STRICT_TRANSPORT_SECURITY;
  if let Some(value) = rules.https_only.as_ref().filter(|_| scheme == "https")
    && !head.has(name)
  {
    head.add(name, value.clone());
  }
}

/// Path and query together, if a server can read them.
pub fn join(path: &str, query: Option<&str>) -> Option<String> {
  let joined = match query {
    Some(query) => format!("{path}?{query}"),
    None => path.to_owned(),
  };
  joined.parse::<http::uri::PathAndQuery>().ok()?;
  Some(joined)
}

/// The answer when no server of a pool can take the request.
pub fn unavailable(server: &VirtualServer) -> Own {
  Own::failure(server.unavailable.status, &server.unavailable.text)
}
