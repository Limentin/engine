use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use http::{HeaderName, HeaderValue, StatusCode};
use limentin_base::Name;
use limentin_expression::{Condition, Field, Moment, RegularExpression, Template};

use crate::access::{check_cors, check_csrf, check_security_headers, check_signed_link};
use crate::basics::{Result, above_zero, check_name, count, seconds, wrong};
use crate::cache::check_caching;
use crate::file::TextOr;
use crate::filter::check_mode;
use crate::{
  Action, Answer, AnswerBody, Ask, CookieChange, Copy, Counter, Fault, Fetch, GoTo, HeaderChange,
  Limiter, Password, Rate, Rule, Share, Split, Table, TableKind, Timeouts, file_rule as file,
};

/// These belong to one connection or to the length of a body, and a rule would only break them.
const NOT_FOR_RULES: [&str; 9] = [
  "connection",
  "content-length",
  "keep-alive",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "http2-settings",
];

/// What a config names, for rules that use it.
#[derive(Default)]
pub struct Names {
  pub pools: HashSet<Name>,
  pub tables: HashSet<Name>,
  pub splits: HashSet<Name>,
  pub counters: HashSet<Name>,
  pub limiters: HashSet<Name>,
  pub plugins: HashSet<Name>,
  pub tokens: HashSet<Name>,
  pub sign_ins: HashSet<Name>,
  pub filters: HashSet<Name>,
  pub bots: HashSet<Name>,
  pub api_keys: HashSet<Name>,
  pub credentials: HashSet<Name>,
  pub caches: HashSet<Name>,
  /// The most that an answer in a cache can have, in bytes.
  pub largest: HashMap<Name, u64>,
  pub policies: Vec<(Name, Vec<Rule>)>,
  /// The tables that look up something from the answer.
  pub about_answers: HashSet<Name>,
  /// The tables, splits, counters and limiters whose key only a request has. For a connection it
  /// would be empty, and an empty key is one without a limit.
  pub only_http: HashSet<(&'static str, Name)>,
  /// The same for what goes through a forward proxy, which has a host and a user.
  pub not_for_forward_proxies: HashSet<(&'static str, Name)>,
  /// And for a device, which has a name.
  pub not_for_mqtt: HashSet<(&'static str, Name)>,
  /// And for a DNS question.
  pub not_for_dns: HashSet<(&'static str, Name)>,
}

impl Names {
  /// The rules of the named policies, then the own ones.
  pub fn rules(&self, place: &str, policies: &[String], own: Vec<file::Rule>) -> Result<Vec<Rule>> {
    let mut rules = Vec::new();
    for name in policies {
      let name = check_name("policy", name)?;
      let Some((_, policy)) = self.policies.iter().find(|(other, _)| *other == name) else {
        return wrong(format!("{place}: there is no policy named {name}"));
      };
      rules.extend(policy.iter().cloned());
    }
    for (number, rule) in own.into_iter().enumerate() {
      rules.push(self.rule(format!("{place}: rule {}", number + 1), rule)?);
    }
    Ok(rules)
  }

  fn rule(&self, place: String, rule: file::Rule) -> Result<Rule> {
    let when = match &rule.when {
      None => None,
      Some(text) => {
        Some(Condition::parse(text).or_else(|error| wrong(format!("{place}: when: {error}")))?)
      }
    };
    if let Some(when) = &when {
      self.fields(&place, when.fields())?;
    }
    let is_json = |field: &Field| matches!(field, Field::Json(_));
    if let Some(when) = &when
      && self.moment(when.fields()) == Moment::Answer
      && when.fields().any(is_json)
    {
      return wrong(json_too_late(&place));
    }
    let too_late = "a rule can't know how the request ends";
    let mut moment = self.moment(when.iter().flat_map(Condition::fields));
    if moment == Moment::End {
      return wrong(format!("{place}: {too_late}"));
    }
    let last = rule.last;
    let after_answer = moment == Moment::Answer;
    let actions = self.actions(&place, rule, after_answer)?;
    if actions.is_empty() && !last {
      return wrong(format!("{place}: it does nothing"));
    }
    for action in &actions {
      let (known, template) = needs(action);
      if after_answer && known != Moment::Answer {
        return wrong(format!(
          "{place}: its condition is about the answer, and then it is too late for all but \
           answer_headers, cookies, fix_redirects, count, plugin, redirect, answer, fetch and \
           go_to"
        ));
      }
      let Some(template) = template else { continue };
      match self.moment(template.fields()) {
        Moment::End => return wrong(format!("{place}: {too_late}")),
        Moment::Answer if !after_answer && (known == Moment::Request || ends(action)) => {
          return wrong(format!(
            "{place}: {:?} needs the answer, which isn't there yet",
            template.text()
          ));
        }
        // It is read before the request goes on, or never.
        Moment::Body if !after_answer => moment = moment.max(Moment::Body),
        _ => {}
      }
      if after_answer && template.fields().any(is_json) {
        return wrong(json_too_late(&place));
      }
      if template.uses_found() && when.is_none() {
        return wrong(format!(
          "{place}: {:?} needs a condition with ~",
          template.text()
        ));
      }
    }
    let jumps = actions.iter().any(|one| matches!(one, Action::GoTo(_)));
    if after_answer && jumps && actions.len() > 1 {
      return wrong(format!(
        "{place}: when the answer decides about go_to, nothing else can be in the same rule"
      ));
    }
    if after_answer && last {
      return wrong(format!("{place}: last is only for rules before the answer"));
    }
    Ok(Rule {
      place,
      when,
      moment,
      actions,
      last,
    })
  }

  /// In the order in which they are done.
  fn actions(&self, place: &str, rule: file::Rule, after_answer: bool) -> Result<Vec<Action>> {
    let mut actions = Vec::new();
    for name in rule.limit.into_iter().flat_map(|names| names.0) {
      let name = known(place, "limiter", &name, &self.limiters)?;
      actions.push(Action::Limit(name));
    }
    if let Some(name) = &rule.bots {
      actions.push(Action::Bots(known(place, "bots", name, &self.bots)?));
    }
    // A browser asks first whether it may, and that question never has a password with it.
    if let Some(cors) = rule.cors {
      actions.push(Action::Cors(Arc::new(check_cors(place, cors)?)));
    }
    if let Some(csrf) = &rule.csrf {
      actions.push(Action::Csrf(check_csrf(place, csrf)?));
    }
    if let Some(link) = &rule.signed_link {
      let link = check_signed_link(self, &format!("{place}: signed_link"), link)?;
      actions.push(Action::SignedLink(link));
    }
    if let Some(name) = &rule.api_key {
      let name = known(place, "api_keys", name, &self.api_keys)?;
      actions.push(Action::ApiKey(name));
    }
    if let Some(name) = &rule.token {
      actions.push(Action::Token(known(place, "tokens", name, &self.tokens)?));
    }
    if let Some(sign_in) = rule.sign_in {
      let (name, optional) = match sign_in {
        TextOr::Text(name) => (name, false),
        TextOr::Table(table) => (table.sign_in, table.optional),
      };
      let name = known(place, "sign-in", &name, &self.sign_ins)?;
      actions.push(Action::SignIn(name, optional));
    }
    if let Some(filter) = rule.filter {
      let (name, mode) = match filter {
        TextOr::Text(name) => (name, None),
        TextOr::Table(table) => (table.name, table.mode),
      };
      let mode = mode.map(|mode| check_mode(&format!("{place}: filter"), &mode));
      actions.push(Action::Filter(match name.as_str() {
        "off" => None,
        name => Some((
          known(place, "filter", name, &self.filters)?,
          mode.transpose()?,
        )),
      }));
    }
    if let Some(password) = rule.password {
      let quoted = format!("Basic realm=\"{}\"", password.realm);
      actions.push(Action::Password(Password {
        file: password.file.into(),
        realm: match HeaderValue::from_str(&quoted) {
          Ok(value) if !password.realm.contains(['"', '\\']) => value,
          _ => {
            return wrong(format!(
              "{place}: realm {:?} has a letter that it can't have",
              password.realm
            ));
          }
        },
      }));
    }
    if let Some(ask) = rule.ask {
      actions.push(Action::Ask(Ask {
        pool: known(place, "pool", &ask.pool, &self.pools)?,
        path: self.path(place, &ask.path)?,
        copy_headers: ask
          .copy_headers
          .iter()
          .map(|name| header(place, name))
          .collect::<Result<_>>()?,
      }));
    }
    for name in rule.count.into_iter().flat_map(|names| names.0) {
      let name = known(place, "counter", &name, &self.counters)?;
      actions.push(Action::Count(name));
    }
    let changes = self.header_changes(place, rule.headers)?;
    actions.extend(changes.into_iter().map(Action::Header));
    if let Some(text) = &rule.rewrite {
      actions.push(Action::Rewrite(self.path(place, text)?));
    }
    if let Some(pool) = &rule.pool {
      actions.push(Action::Pool(known(place, "pool", pool, &self.pools)?));
    }
    if let Some(timeouts) = rule.timeouts {
      let time = |time: Option<u32>| time.map(|time| Duration::from_millis(u64::from(time)));
      let (answer, one_try) = (time(timeouts.answer_ms), time(timeouts.try_ms));
      if answer.or(one_try).is_none() || answer.min(one_try) == Some(Duration::ZERO) {
        return wrong(format!(
          "{place}: timeouts need answer_ms or try_ms, above 0"
        ));
      }
      actions.push(Action::Timeouts(Timeouts { answer, one_try }));
    }
    if let Some(name) = &rule.credentials {
      let name = known(place, "credentials", name, &self.credentials)?;
      actions.push(Action::Credentials(name));
    }
    for name in rule.plugin.into_iter().flat_map(|names| names.0) {
      actions.push(Action::Plugin(known(
        place,
        "plugin",
        &name,
        &self.plugins,
      )?));
    }
    if let Some(cache) = rule.cache {
      actions.push(Action::Cache(check_caching(self, place, cache)?));
    }
    if let Some(copy) = rule.copy_to {
      let (pool, percent) = match copy {
        TextOr::Text(pool) => (pool, 100.0),
        TextOr::Table(copy) => (copy.pool, copy.percent),
      };
      actions.push(Action::CopyTo(Copy {
        pool: known(place, "pool", &pool, &self.pools)?,
        share: share(place, percent)?,
      }));
    }
    if let Some(fault) = rule.fault {
      if fault.delay_ms == 0 && fault.status.is_none() {
        return wrong(format!("{place}: a fault needs delay_ms or status"));
      }
      actions.push(Action::Fault(Fault {
        share: share(place, fault.percent)?,
        delay: Duration::from_millis(u64::from(fault.delay_ms)),
        status: fault.status.map(|code| status(place, code)).transpose()?,
      }));
    }
    if let Some(headers) = &rule.security_headers {
      let headers = check_security_headers(place, headers)?;
      actions.push(Action::SecurityHeaders(Arc::new(headers)));
    }
    if rule.fix_redirects {
      actions.push(Action::FixRedirects);
    }
    if let Some(cookies) = rule.cookies {
      actions.push(Action::Cookies(cookie_change(place, cookies)?));
    }
    let changes = self.header_changes(place, rule.answer_headers)?;
    actions.extend(changes.into_iter().map(Action::AnswerHeader));
    let mut endings = 0;
    if let Some(redirect) = rule.redirect {
      let (to, code) = match redirect {
        TextOr::Text(to) => (to, 302),
        TextOr::Table(redirect) => (redirect.to, redirect.status),
      };
      if ![301, 302, 303, 307, 308].contains(&code) {
        return wrong(format!("{place}: {code} is not a redirect"));
      }
      let to = self.template(place, &to)?;
      actions.push(Action::Redirect(to, status(place, code)?));
      endings += 1;
    }
    if let Some(answer) = rule.answer {
      actions.push(Action::Answer(self.answer(place, answer, after_answer)?));
      endings += 1;
    }
    if let Some(fetch) = rule.fetch {
      actions.push(Action::Fetch(Fetch {
        pool: known(place, "pool", &fetch.pool, &self.pools)?,
        path: self.path(place, &fetch.path)?,
        status: fetch.status.map(|code| status(place, code)).transpose()?,
      }));
      endings += 1;
    }
    if rule.refuse {
      actions.push(Action::Refuse);
      endings += 1;
    }
    if let Some(to) = &rule.go_to {
      actions.push(Action::GoTo(self.go_to(&format!("{place}: go_to"), to)?));
      endings += 1;
    }
    if endings > 1 {
      return wrong(format!(
        "{place}: write only one of redirect, answer, fetch, refuse and go_to"
      ));
    }
    Ok(actions)
  }

  fn answer(&self, place: &str, answer: file::Answer, after_answer: bool) -> Result<Answer> {
    Ok(Answer {
      status: match answer.status {
        None if after_answer => None,
        code => Some(status(place, code.unwrap_or(200))?),
      },
      content_type: HeaderValue::from_str(&answer.content_type)
        .or_else(|_| wrong(format!("{place}: {:?} is no type", answer.content_type)))?,
      body: match (answer.text, answer.file) {
        (Some(_), Some(_)) => {
          return wrong(format!("{place}: an answer has a text or a file"));
        }
        (text, None) => AnswerBody::Text(self.template(place, &text.unwrap_or_default())?),
        (None, Some(file)) => AnswerBody::File(file.into()),
      },
    })
  }

  fn header_changes(&self, place: &str, headers: file::Headers) -> Result<Vec<HeaderChange>> {
    let mut changes = Vec::new();
    for name in &headers.remove {
      changes.push(HeaderChange::Remove(header(place, name)?));
    }
    for (name, value) in &headers.set {
      let value = self.template(place, value)?;
      changes.push(HeaderChange::Set(header(place, name)?, value));
    }
    for (name, value) in &headers.add {
      let value = self.template(place, value)?;
      changes.push(HeaderChange::Add(header(place, name)?, value));
    }
    Ok(changes)
  }

  fn path(&self, place: &str, text: &str) -> Result<Template> {
    if !text.starts_with(['/', '$']) {
      return wrong(format!(
        "{place}: the path {text:?} must start with a slash"
      ));
    }
    self.template(place, text)
  }

  /// A path, or the name of a route.
  pub fn go_to(&self, place: &str, text: &str) -> Result<GoTo> {
    if text.starts_with(['/', '$']) {
      return self.template(place, text).map(GoTo::Path);
    }
    check_name("route", text).map(GoTo::Route).or_else(|_| {
      wrong(format!(
        "{place}: {text:?} is neither a path, which starts with a slash, nor the name of a route"
      ))
    })
  }

  pub fn template(&self, place: &str, text: &str) -> Result<Template> {
    let template = Template::parse(text).or_else(|error| wrong(format!("{place}: {error}")))?;
    self.fields(place, template.fields())?;
    Ok(template)
  }

  /// When all of these are known.
  pub fn moment<'a>(&self, fields: impl Iterator<Item = &'a Field>) -> Moment {
    let moments = fields.map(|field| match field {
      Field::Table(name) if self.about_answers.contains(name) => Moment::Answer,
      other => other.moment(),
    });
    moments.max().unwrap_or(Moment::Request)
  }

  /// Whether the names in them exist.
  pub fn fields<'a>(&self, place: &str, fields: impl Iterator<Item = &'a Field>) -> Result<()> {
    for field in fields {
      let (what, name, names) = match field {
        Field::Table(name) => ("table", name, &self.tables),
        Field::Split(name) => ("split", name, &self.splits),
        Field::Counter(name) => ("counter", name, &self.counters),
        _ => continue,
      };
      if !names.contains(name) {
        return wrong(format!("{place}: there is no {what} named {name}"));
      }
    }
    Ok(())
  }

  pub fn limiter(&self, limiter: file::Limiter) -> Result<Limiter> {
    let name = check_name("limiter", &limiter.name)?;
    let what = format!("limiter {name}");
    let by = self.template(&what, &limiter.by)?;
    if self.moment(by.fields()) != Moment::Request {
      return wrong(format!("{what}: by must be known when the request comes"));
    }
    if limiter.requests.is_none()
      && limiter.concurrent.is_none()
      && limiter.bytes_per_second.is_none()
    {
      return wrong(format!(
        "{what}: it needs requests, concurrent or bytes_per_second"
      ));
    }
    if limiter.requests.is_none() && limiter.burst > 0 {
      return wrong(format!("{what}: burst needs requests"));
    }
    let rate = match limiter.requests {
      None => None,
      Some(requests) => Some(Rate {
        requests: above_zero(&format!("{what}: requests"), requests)?,
        per: seconds(&format!("{what}: seconds"), limiter.seconds)?,
        burst: limiter.burst,
      }),
    };
    let concurrent = limiter
      .concurrent
      .map(|most| count(&format!("{what}: concurrent"), most));
    let bytes = limiter
      .bytes_per_second
      .map(|most| above_zero(&format!("{what}: bytes_per_second"), most).map(u64::from));
    Ok(Limiter {
      by,
      rate,
      concurrent: concurrent.transpose()?,
      bytes_per_second: bytes.transpose()?,
      status: status(&what, limiter.status)?,
      dry_run: limiter.dry_run,
      entries: count(&format!("{what}: entries"), limiter.entries)?,
      name,
    })
  }
}

fn json_too_late(place: &str) -> String {
  format!("{place}: a rule about the answer can't read the body of the request any more")
}

/// When the backend's answer is still open to an action, and the text that it fills in.
fn needs(action: &Action) -> (Moment, Option<&Template>) {
  match action {
    Action::Limit(_)
    | Action::Password(_)
    | Action::Cors(_)
    | Action::Csrf(_)
    | Action::Token(_)
    | Action::SignIn(..)
    | Action::ApiKey(_)
    | Action::SignedLink(_)
    | Action::Credentials(_)
    | Action::Bots(_)
    | Action::Filter(_)
    | Action::Pool(_)
    | Action::Timeouts(_)
    | Action::CopyTo(_)
    | Action::Cache(_)
    | Action::Refuse
    | Action::Fault(_) => (Moment::Request, None),
    Action::Ask(ask) => (Moment::Request, Some(&ask.path)),
    Action::Rewrite(to) => (Moment::Request, Some(to)),
    Action::GoTo(GoTo::Path(to)) => (Moment::Answer, Some(to)),
    Action::GoTo(GoTo::Route(_)) => (Moment::Answer, None),
    Action::Header(change) => (Moment::Request, change.value()),
    Action::SecurityHeaders(_)
    | Action::Count(_)
    | Action::Plugin(_)
    | Action::FixRedirects
    | Action::Cookies(_) => (Moment::Answer, None),
    Action::AnswerHeader(one) => (Moment::Answer, one.value()),
    Action::Redirect(to, _) => (Moment::Answer, Some(to)),
    Action::Fetch(fetch) => (Moment::Answer, Some(&fetch.path)),
    Action::Answer(answer) => match &answer.body {
      AnswerBody::Text(text) => (Moment::Answer, Some(text)),
      AnswerBody::File(_) => (Moment::Answer, None),
    },
  }
}

/// Whether the request is over with it.
fn ends(action: &Action) -> bool {
  matches!(
    action,
    Action::Redirect(..) | Action::Answer(_) | Action::Fetch(_) | Action::GoTo(_)
  )
}

/// A rule for something that isn't about requests, and that can only limit, count, refuse and
/// maybe choose a pool. `lacking` has the names of what needs more than `has`.
pub fn check_own_rule(
  rule: &Rule,
  what: &str,
  lacking: &HashSet<(&'static str, Name)>,
  has: impl Fn(&Field) -> bool,
  has_pools: bool,
) -> Result<()> {
  let place = &rule.place;
  if rule.moment != Moment::Request {
    return wrong(format!(
      "{place}: a rule for {what} runs before anything was sent"
    ));
  }
  let check = |kind: &'static str, name: &Name| {
    if lacking.contains(&(kind, name.clone())) {
      return wrong(format!(
        "{place}: {kind} {name} looks at something that {what} doesn't have"
      ));
    }
    Ok(())
  };
  for field in rule.when.iter().flat_map(|when| when.fields()) {
    match field {
      Field::Table(name) => check("table", name)?,
      Field::Split(name) => check("split", name)?,
      Field::Counter(name) => check("counter", name)?,
      field if has(field) => {}
      field => return wrong(format!("{place}: {what} has no {}", field.name())),
    }
  }
  for action in &rule.actions {
    match action {
      Action::Limit(name) => check("limiter", name)?,
      Action::Count(name) => check("counter", name)?,
      Action::Refuse => {}
      Action::Pool(_) if has_pools => {}
      _ => {
        let pool = if has_pools { ", pool" } else { "" };
        return wrong(format!(
          "{place}: {what} only knows limit, count{pool} and refuse"
        ));
      }
    }
  }
  Ok(())
}

pub fn known(place: &str, what: &str, name: &str, names: &HashSet<Name>) -> Result<Name> {
  let name = check_name(what, name)?;
  if names.contains(&name) {
    return Ok(name);
  }
  wrong(format!("{place}: there is no {what} named {name}"))
}

pub fn header(place: &str, name: &str) -> Result<HeaderName> {
  let Ok(name) = name.parse::<HeaderName>() else {
    return wrong(format!("{place}: {name:?} can't be the name of a header"));
  };
  if NOT_FOR_RULES.contains(&name.as_str()) {
    return wrong(format!("{place}: {name} is not for rules"));
  }
  Ok(name)
}

fn status(place: &str, code: u16) -> Result<StatusCode> {
  match StatusCode::from_u16(code) {
    Ok(status) if (200..=599).contains(&code) => Ok(status),
    _ => wrong(format!("{place}: {code} is not a status from 200 to 599")),
  }
}

pub fn share(place: &str, percent: f64) -> Result<Share> {
  let hundredths = (percent * 100.0).round();
  if !(1.0..=10_000.0).contains(&hundredths) {
    return wrong(format!("{place}: percent is from 0.01 to 100"));
  }
  #[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "it is a whole number from 1 to 10000"
  )]
  Ok(Share(hundredths as u32))
}

fn cookie_change(place: &str, cookies: file::Cookies) -> Result<CookieChange> {
  let is_good = |text: &String| !text.contains([';', ',', '\r', '\n']) && text.is_ascii();
  if !cookies.domain.iter().chain(&cookies.path).all(is_good) {
    return wrong(format!("{place}: domain or path can't be in a cookie"));
  }
  let same_site = match cookies.same_site.as_deref() {
    None => None,
    Some(name @ ("Strict" | "Lax" | "None")) => Some(name.to_owned()),
    Some(other) => {
      return wrong(format!(
        "{place}: same_site is Strict, Lax or None, not {other:?}"
      ));
    }
  };
  Ok(CookieChange {
    domain: cookies.domain,
    path: cookies.path,
    secure: cookies.secure,
    http_only: cookies.http_only,
    same_site,
  })
}

/// The key of a table, a split or a counter. It can't ask for another one of them, or two could
/// ask each other for ever.
fn key(what: &str, text: &str) -> Result<Template> {
  let template = any_key(what, text)?;
  if template.moment() != Moment::Request {
    return wrong(format!("{what}: by must be known when the request comes"));
  }
  Ok(template)
}

fn any_key(what: &str, text: &str) -> Result<Template> {
  let template = Template::parse(text).or_else(|error| wrong(format!("{what}: by: {error}")))?;
  let has_key =
    |field: &Field| matches!(field, Field::Table(_) | Field::Split(_) | Field::Counter(_));
  if template.fields().any(has_key) {
    return wrong(format!("{what}: by can't use tables, splits or counters"));
  }
  if template.fields().next().is_none() {
    return wrong(format!("{what}: by is the same for every request"));
  }
  Ok(template)
}

pub fn check_table(table: file::Table) -> Result<Table> {
  let name = check_name("table", &table.name)?;
  let what = format!("table {name}");
  let kind = match (table.kind.as_str(), table.value) {
    ("place", Some(value)) => TableKind::Place(value.split('.').map(str::to_owned).collect()),
    ("place", None) => {
      return wrong(format!(
        "{what}: a place needs value, for example \"country.iso_code\""
      ));
    }
    (_, Some(_)) => return wrong(format!("{what}: value is only for kind = \"place\"")),
    ("text", None) => TableKind::Text {
      ignore_case: table.ignore_case,
    },
    ("range", None) => TableKind::Range,
    ("network", None) => TableKind::Network,
    (other, None) => {
      return wrong(format!(
        "{what}: kind is text, range, network or place, not {other:?}"
      ));
    }
  };
  let is_text = matches!(kind, TableKind::Text { .. });
  if !is_text && (table.ignore_case || !table.patterns.is_empty()) {
    return wrong(format!(
      "{what}: ignore_case and patterns are only for kind = \"text\""
    ));
  }
  let mut patterns = Vec::new();
  for one in table.patterns {
    let pattern = RegularExpression::parse(&one.matches);
    let pattern = pattern.or_else(|error| wrong(format!("{what}: patterns: {error}")))?;
    patterns.push((pattern, one.value));
  }
  let is_place = matches!(kind, TableKind::Place(_));
  if is_place && (table.file.is_none() || !table.entries.is_empty()) {
    return wrong(format!("{what}: places come from a file"));
  }
  let entries: Vec<(String, String)> = table.entries.into_iter().collect();
  for (key, _) in &entries {
    if let Err(why) = kind.check(key) {
      return wrong(format!("{what}: {why}"));
    }
  }
  // What the answer says can be looked up too, by rules about the answer.
  let by = any_key(&what, &table.by)?;
  if ![Moment::Request, Moment::Answer].contains(&by.moment()) {
    return wrong(format!(
      "{what}: by is something from the head of the request or of the answer"
    ));
  }
  Ok(Table {
    by,
    kind,
    entries,
    patterns,
    file: table.file.map(PathBuf::from),
    default: table.default,
    name,
  })
}

pub fn check_split(split: file::Split) -> Result<Split> {
  let name = check_name("split", &split.name)?;
  let what = format!("split {name}");
  let mut parts = Vec::new();
  let by_weight = split.parts.iter().any(|part| part.weight.is_some());
  for part in split.parts {
    let size = match (part.percent, part.weight) {
      (Some(percent), None) if !by_weight => share(&what, percent)?.0,
      (None, Some(weight)) => weight,
      _ => {
        return wrong(format!(
          "{what}: every part has a percent, or every part has a weight"
        ));
      }
    };
    parts.push((part.value, size));
  }
  let sum: u64 = parts.iter().map(|(_, size)| u64::from(*size)).sum();
  if by_weight && sum == 0 {
    return wrong(format!("{what}: one part needs a weight above 0"));
  }
  if !by_weight && sum != u64::from(Share::ALL.0) {
    return wrong(format!("{what}: the parts must be 100 percent together"));
  }
  Ok(Split {
    by: key(&what, &split.by)?,
    parts,
    name,
  })
}

pub fn check_counter(counter: file::Counter) -> Result<Counter> {
  let name = check_name("counter", &counter.name)?;
  let what = format!("counter {name}");
  Ok(Counter {
    by: key(&what, &counter.by)?,
    window: seconds(&format!("{what}: seconds"), counter.seconds)?,
    entries: count(&format!("{what}: entries"), counter.entries)?,
    name,
  })
}
