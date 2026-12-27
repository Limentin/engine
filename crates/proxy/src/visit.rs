use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::request::Parts;
use http::uri::PathAndQuery;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode, header};
use http_body::Body as _;
use http_body_util::BodyExt;
use limentin_base::{Name, QuietLog};
use limentin_config::{
  Action, Answer, AnswerBody, Ask, Caching, Fault, FilterMode, HeaderChange, Moment, Password,
  Rule, Share, Template,
};
use limentin_expression::Found;
use limentin_http::{
  Body, TooLong, change_cookies, fix_location, full, limit_idle, limit_size, read_ahead, take_out,
};
use limentin_limits::{Refused, Speed, key_of};
use limentin_request::{clean_path, merge_slashes};
use tokio::time::{sleep, timeout};

use crate::entry::{Extra, add_security};
use crate::exchange::{Exchange, Way};
use crate::facts::{Answered, Known};
use crate::filter::Checked;
use crate::forward::Guard;
use crate::reply::{Failure, From, Reply};
use crate::snapshot::Snapshot;

/// What we read of an answer that only its head matters of, so that its connection can be used
/// again.
const SMALL: usize = 64 * 1024;

const FORWARDED_METHOD: HeaderName = HeaderName::from_static("x-forwarded-method");
const FORWARDED_URI: HeaderName = HeaderName::from_static("x-forwarded-uri");

static DRY_RUNS: LazyLock<QuietLog> = LazyLock::new(QuietLog::default);
static LEFT_OUT: LazyLock<QuietLog> = LazyLock::new(QuietLog::default);

/// One request, and what the rules made of it so far.
pub struct Visit<'a> {
  pub snapshot: &'a Arc<Snapshot>,
  /// What rules ask about.
  pub known: Known,
  /// What the backend gets.
  pub parts: Parts,
  pub body: Body,
  has_read_body: bool,
  /// Set when the route limits the body.
  too_long: Option<TooLong>,
  pub way: Way,
  /// Instead of the pool of the route.
  pub pool: Option<&'a Name>,
  pub is_rewritten: bool,
  /// Until when an answer has to begin.
  pub answer_until: Option<tokio::time::Instant>,
  /// The headers before the first rule, if a cache may have to know what changed.
  pub before: Option<HeaderMap>,
  pub caching: Option<&'a Arc<Caching>>,
  /// What the backend gets to see of ours.
  pub credentials: Option<&'a Name>,
  pub extra: Extra,
  /// What looks for attacks.
  pub filter: Option<(&'a Name, Option<FilterMode>)>,
  /// What it found, if it wants to see the answer too.
  pub checked: Option<Box<Checked<'a>>>,
  copies: Vec<&'a Name>,
  /// What to do with the answer, and what the condition had found.
  pub for_answer: Vec<(&'a Action, Found)>,
  /// The name of the next route. Without one, the path decides.
  pub goes_to: Option<&'a Name>,
  /// Whether an answer has sent the request to another route.
  pub has_gone_on: bool,
  /// They last until the answer is through.
  pub guards: Vec<Guard>,
  pub speeds: Vec<Speed>,
  /// Those that wait for the answer.
  pub plugins: Vec<limentin_plugin_host::Visit>,
}

fn too_long() -> Failure {
  Failure::new(StatusCode::PAYLOAD_TOO_LARGE, "the body is too long")
}

/// What comes after some rules.
pub enum Next {
  MoreRules,
  /// To the backend, without any other rule.
  Backend,
  /// To the route that `goes_to` says.
  Jump,
  Answer(Reply),
}

impl<'a> Visit<'a> {
  pub fn new(
    snapshot: &'a Arc<Snapshot>,
    known: Known,
    parts: Parts,
    body: Body,
    way: Way,
  ) -> Self {
    let has_caches = !snapshot.config.caches.is_empty();
    Self {
      before: has_caches.then(|| parts.headers.clone()),
      caching: None,
      credentials: None,
      extra: Extra::default(),
      filter: None,
      checked: None,
      snapshot,
      known,
      parts,
      body,
      has_read_body: false,
      too_long: None,
      way,
      pool: None,
      is_rewritten: false,
      answer_until: None,
      copies: Vec::new(),
      for_answer: Vec::new(),
      goes_to: None,
      has_gone_on: false,
      guards: Vec::new(),
      speeds: Vec::new(),
      plugins: Vec::new(),
    }
  }

  /// Runs the rules that don't wait for the answer.
  ///
  /// # Errors
  /// When a rule turns the request away.
  pub async fn run(&mut self, rules: &'a [Rule]) -> Result<Next, Failure> {
    for rule in rules.iter().filter(|rule| rule.moment != Moment::Answer) {
      if rule.moment == Moment::Body && self.needs_body(rule) {
        self.read_body().await?;
      }
      let mut found = Found::default();
      if let Some(when) = &rule.when
        && !when.holds(&self.known, &mut found)
      {
        continue;
      }
      for action in &rule.actions {
        if let Some(reply) = self.act(action, &found).await? {
          return Ok(Next::Answer(reply));
        }
      }
      if rule.jump().is_some() {
        return Ok(Next::Jump);
      }
      if rule.last {
        return Ok(Next::Backend);
      }
    }
    Ok(Next::MoreRules)
  }

  fn needs_body(&self, rule: &Rule) -> bool {
    let when = rule.when.as_ref();
    // If it holds anyway, the actions use the body.
    when.and_then(|when| when.holds_without_body(&self.known)) != Some(false)
  }

  async fn read_body(&mut self) -> Result<(), Failure> {
    if std::mem::replace(&mut self.has_read_body, true) {
      return Ok(());
    }
    if self.known.headers.contains_key(header::CONTENT_ENCODING) {
      // Or anyone could hide a body from the rules by packing it.
      let text = "the rules here can't read a packed body";
      return Err(Failure::new(StatusCode::UNSUPPORTED_MEDIA_TYPE, text));
    }
    let most = self.snapshot.config.limits.inspect_bytes;
    let Some(whole) = self.read_ahead(most).await? else {
      let text = "the body is longer than what the rules here can read";
      return Err(Failure::new(StatusCode::PAYLOAD_TOO_LARGE, text));
    };
    self.known.json = serde_json::from_slice(&whole).ok();
    Ok(())
  }

  /// # Errors
  /// When the client says itself that the body is longer.
  pub fn limit_body(&mut self, most: u64) -> Result<(), Failure> {
    if self.body.size_hint().lower() > most {
      return Err(too_long());
    }
    let (body, too_long) = limit_size(std::mem::replace(&mut self.body, full("")), most);
    self.body = body;
    self.too_long = Some(too_long);
    Ok(())
  }

  /// A body that breaks off because of our limit is no trouble of the backend.
  pub fn blame(&mut self, failure: Failure) -> Failure {
    let failure = match &self.too_long {
      Some(limit) if limit.happened() => too_long(),
      _ => failure,
    };
    self.known.refusal = Some(failure.cause.as_ref().unwrap_or(&failure.text).clone());
    failure
  }

  /// Waits for the start of the body, or for all of it, which it then returns.
  pub async fn read_ahead(&mut self, most: usize) -> Result<Option<Bytes>, Failure> {
    let body = limit_idle(std::mem::replace(&mut self.body, full("")), self.way.idle);
    let ahead = read_ahead(body, most).await;
    let ahead = ahead.map_err(|_| {
      let text = "the body broke off, or stopped for too long";
      Failure::new(StatusCode::REQUEST_TIMEOUT, text)
    })?;
    self.body = ahead.body;
    Ok(ahead.whole)
  }

  /// A slow client doesn't keep a backend busy.
  pub async fn wait_for(&mut self, most: usize) -> Result<(), Failure> {
    if most > 0 && !self.way.websocket {
      self.read_ahead(most).await?;
    }
    Ok(())
  }

  /// What is rare has its state in a box. Otherwise every request would have to carry the room for
  /// it, and be copied with it.
  async fn act(&mut self, action: &'a Action, found: &Found) -> Result<Option<Reply>, Failure> {
    match action {
      Action::Limit(name) => self.limit(name)?,
      Action::Cors(rules) => return Ok(self.cors(rules)),
      Action::Csrf(trusted) => self.csrf(trusted)?,
      Action::SignedLink(link) => self.check_link(link, found)?,
      Action::ApiKey(name) => self.check_api_key(name)?,
      Action::Token(name) => Box::pin(self.check_token(name)).await?,
      Action::SignIn(name, optional) => {
        return Box::pin(self.check_sign_in(name, *optional)).await;
      }
      Action::Bots(name) => return self.look_at_visitor(name),
      Action::Filter(choice) => {
        self.filter = choice.as_ref().map(|(name, mode)| (name, *mode));
      }
      Action::Credentials(name) => self.credentials = Some(name),
      Action::Password(password) => Box::pin(self.ask_password(password)).await?,
      Action::Ask(ask) => return Box::pin(self.ask_service(ask, found)).await,
      Action::Count(name) => self.count(name),
      Action::Refuse => return Ok(Some(Reply::silence())),
      Action::GoTo(to) => self.go_to(to, found)?,
      Action::Header(change) => {
        let value = change.value().map(|value| value.fill(&self.known, found));
        if !change_header(&mut self.parts.headers, change, value.as_deref()) {
          return Err(Failure::bad_request("a header would not be valid"));
        }
      }
      Action::Rewrite(to) => self.rewrite(to, found)?,
      Action::Pool(pool) => self.pool = Some(pool),
      Action::Cache(caching) => self.caching = Some(caching),
      Action::Timeouts(timeouts) => {
        let until = |time| tokio::time::Instant::from_std(self.known.started).checked_add(time);
        self.answer_until = timeouts.answer.and_then(until);
        self.way.one_try = timeouts.one_try;
      }
      Action::Plugin(name) => return Box::pin(self.run_plugin(name)).await,
      Action::CopyTo(copy) => {
        if happens(copy.share) {
          self.copies.push(&copy.pool);
        }
      }
      Action::Fault(fault) => cause(fault).await?,
      Action::AnswerHeader(_)
      | Action::FixRedirects
      | Action::Cookies(_)
      | Action::SecurityHeaders(_) => {
        self.for_answer.push((action, found.clone()));
      }
      Action::Redirect(to, status) => {
        return self.redirect(to, *status, found).map(Reply::own).map(Some);
      }
      Action::Answer(answer) => return Ok(Some(Reply::own(self.own_answer(answer, found)))),
      Action::Fetch(fetch) => {
        let mut reply = Box::pin(self.fetch(&fetch.pool, &fetch.path, found)).await?;
        if let Some(status) = fetch.status {
          *reply.response.status_mut() = status;
          reply.status = status;
        }
        return Ok(Some(reply));
      }
    }
    Ok(None)
  }

  pub fn rewrite(&mut self, to: &Template, found: &Found) -> Result<(), Failure> {
    let (path, query) = self.path(to, found)?;
    self.known.path = path;
    // The one of the client stays, unless the rule has its own.
    if to.has_query() {
      self.known.query = query;
    }
    self.is_rewritten = true;
    Ok(())
  }

  fn limit(&mut self, name: &Name) -> Result<(), Failure> {
    let Some(by) = self.snapshot.limiters.key(name) else {
      return Ok(());
    };
    let key = key_of(by, &self.known);
    let Some((result, pass)) = self.snapshot.limiters.enter(name, &key, Instant::now()) else {
      return Ok(());
    };
    match result {
      Err(Refused {
        status,
        again_in,
        dry_run: false,
      }) => {
        let mut failure = Failure::new(status, "too many requests");
        if let Some(again_in) = again_in {
          let seconds = again_in.as_secs() + 1;
          let value = HeaderValue::from(seconds);
          failure.headers.insert(header::RETRY_AFTER, value);
        }
        return Err(failure);
      }
      Err(_) => DRY_RUNS.log(&format!("limiter {name} would refuse {key:?}")),
      Ok(()) => {}
    }
    self.speeds.extend(pass.speed());
    self.guards.push(Arc::new(pass));
    Ok(())
  }

  fn count(&self, name: &Name) {
    let counters = &self.snapshot.config.counters;
    self.snapshot.counts.count_for(counters, name, &self.known);
  }

  async fn ask_password(&mut self, password: &Password) -> Result<(), Failure> {
    let sent = self.known.headers.get(header::AUTHORIZATION);
    let sent = sent.and_then(|value| value.to_str().ok());
    if let Some(sent) = sent
      && let Some(users) = self.snapshot.passwords(&password.file)
      && let Some(name) = users.check(sent).await
    {
      self.known.user = Some(name);
      return Ok(());
    }
    let mut failure = Failure::new(StatusCode::UNAUTHORIZED, "a name and a password, please");
    let realm = password.realm.clone();
    failure.headers.insert(header::WWW_AUTHENTICATE, realm);
    Err(failure)
  }

  /// Another service sees the head of the request and says whether it may pass.
  async fn ask_service(&mut self, ask: &Ask, found: &Found) -> Result<Option<Reply>, Failure> {
    let mut headers = HeaderMap::new();
    if let Ok(method) = HeaderValue::from_str(self.known.method.as_str()) {
      headers.insert(FORWARDED_METHOD, method);
    }
    let uri = self
      .parts
      .uri
      .path_and_query()
      .map_or("/", PathAndQuery::as_str);
    if let Ok(uri) = HeaderValue::from_str(uri) {
      headers.insert(FORWARDED_URI, uri);
    }
    let reply = self.get(Method::GET, &ask.pool, &ask.path, found, headers);
    let reply = reply.await.map_err(|failure| {
      LEFT_OUT.log(&format!(
        "pool {}: nobody says who may pass: {}",
        ask.pool, failure.text
      ));
      Failure::new(
        StatusCode::BAD_GATEWAY,
        "nobody can say whether you may pass",
      )
    })?;
    let status = reply.status;
    if status.is_success() {
      let (answer, body) = reply.response.into_parts();
      for name in &ask.copy_headers {
        // What the client says about itself never gets through.
        take_out(&mut self.parts.headers, name);
        for value in answer.headers.get_all(name) {
          self.parts.headers.append(name, value.clone());
        }
      }
      drain(body, self.way.idle).await;
      return Ok(None);
    }
    if status.is_redirection() || matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
    {
      return Ok(Some(reply));
    }
    LEFT_OUT.log(&format!(
      "pool {}: status {status} for who may pass",
      ask.pool
    ));
    let text = "nobody can say whether you may pass";
    Err(Failure::new(StatusCode::BAD_GATEWAY, text))
  }

  /// What a pool has at some path, instead of what the client asked for.
  async fn fetch(&mut self, pool: &Name, path: &Template, found: &Found) -> Result<Reply, Failure> {
    let method = match self.known.method {
      Method::HEAD => Method::HEAD,
      _ => Method::GET,
    };
    self.get(method, pool, path, found, HeaderMap::new()).await
  }

  async fn get(
    &mut self,
    method: Method,
    pool: &Name,
    path: &Template,
    found: &Found,
    headers: HeaderMap,
  ) -> Result<Reply, Failure> {
    let (path, query) = self.path(path, found)?;
    let path = join(&path, query.as_deref())?;
    let mut parts = self.parts.clone();
    parts.method = method;
    for name in [
      header::CONTENT_LENGTH,
      header::CONTENT_TYPE,
      header::CONTENT_ENCODING,
      header::CONNECTION,
      header::UPGRADE,
      header::SEC_WEBSOCKET_KEY,
      header::SEC_WEBSOCKET_VERSION,
      header::RANGE,
      header::IF_RANGE,
    ] {
      parts.headers.remove(name);
    }
    parts.headers.extend(headers);
    let way = Way {
      only: None,
      one_try: None,
      websocket: false,
      ..self.way
    };
    if let Some(pool) = self.snapshot.pools.get(pool) {
      pool.note_hash_key(&self.known, &mut parts.extensions);
    }
    let exchange = Exchange::new(self.snapshot, pool, &parts, &path, full(""), way);
    let nobody = || Failure::new(StatusCode::SERVICE_UNAVAILABLE, "no server is available");
    let (response, taken) = exchange.ok_or_else(nobody)?.run(nobody()).await?;
    let from = From::of(&taken);
    let response = response.map(|body| {
      let body = limit_idle(body, way.idle);
      limentin_http::hold(body, taken)
    });
    Ok(Reply::from_backend(response, from))
  }

  fn path(&self, to: &Template, found: &Found) -> Result<(String, Option<String>), Failure> {
    let bad = || Failure::bad_request("the path is not valid");
    let (path, query) = to.fill_target(&self.known, found).ok_or_else(bad)?;
    let path = clean_path(&path).map_err(|_| bad())?;
    let query = query.filter(|query| !query.is_empty());
    join(&path, query.as_deref())?;
    Ok((merge_slashes(&path), query))
  }

  fn redirect(
    &self,
    to: &Template,
    status: StatusCode,
    found: &Found,
  ) -> Result<Response<Body>, Failure> {
    let to = to.fill(&self.known, found);
    let location = HeaderValue::from_str(&to)
      .map_err(|_| Failure::bad_request("there is no such place to go to"))?;
    let mut response = Response::new(full(""));
    *response.status_mut() = status;
    response.headers_mut().insert(header::LOCATION, location);
    Ok(response)
  }

  fn own_answer(&self, answer: &Answer, found: &Found) -> Response<Body> {
    let body = match &answer.body {
      AnswerBody::Text(text) => full(text.fill(&self.known, found).into_owned()),
      AnswerBody::File(file) => full(self.snapshot.answer_file(file).unwrap_or_default()),
    };
    let mut response = Response::new(body);
    *response.status_mut() = answer.status.unwrap_or_default();
    if response.status() != StatusCode::NO_CONTENT {
      let kind = answer.content_type.clone();
      response.headers_mut().insert(header::CONTENT_TYPE, kind);
    }
    response
  }

  /// For a pool that chooses servers by what is known about the request.
  pub fn note_hash_key(&mut self, pool: &Name) {
    if let Some(pool) = self.snapshot.pools.get(pool) {
      pool.note_hash_key(&self.known, &mut self.parts.extensions);
    }
  }

  /// Sends the request, as the backend will get it, to those who only listen.
  pub async fn send_copies(&mut self, path: &PathAndQuery) -> Result<(), Failure> {
    if self.copies.is_empty() || self.way.websocket {
      return Ok(());
    }
    let most = self.snapshot.config.limits.inspect_bytes;
    let Some(whole) = self.read_ahead(most).await? else {
      LEFT_OUT.log("a request was not copied, because its body is too long");
      return Ok(());
    };
    for pool in std::mem::take(&mut self.copies) {
      let Ok(place) = Arc::clone(&self.snapshot.copies).try_acquire_owned() else {
        LEFT_OUT.log("a request was not copied, because too many copies are on their way");
        continue;
      };
      self.note_hash_key(pool);
      let (snapshot, pool) = (Arc::clone(self.snapshot), pool.clone());
      let (parts, path, body) = (self.parts.clone(), path.clone(), full(whole.clone()));
      let way = self.way;
      tokio::spawn(async move {
        let nobody = Failure::new(StatusCode::SERVICE_UNAVAILABLE, "");
        if let Some(exchange) = Exchange::new(&snapshot, &pool, &parts, &path, body, way)
          && let Ok((response, taken)) = exchange.run(nobody).await
        {
          drain(limit_idle(response.into_body(), way.idle), way.idle).await;
          drop(taken);
        }
        drop(place);
      });
    }
    Ok(())
  }

  /// Runs the rules about the answer, those of `lists` and those that earlier rules left for it.
  /// `prefix` is what the gateway took off the path.
  pub async fn finish(&mut self, lists: [&'a [Rule]; 2], prefix: &str, reply: Reply) -> Reply {
    let is_empty = |rules: &&[Rule]| rules.iter().all(|rule| rule.moment != Moment::Answer);
    if self.for_answer.is_empty()
      && self.plugins.is_empty()
      && self.extra.is_empty()
      && lists.iter().all(is_empty)
    {
      return reply;
    }
    self.known.answer = Some(Answered {
      status: reply.status,
      headers: reply.response.headers().clone(),
      server: reply.from.as_ref().and_then(|from| from.server.clone()),
    });
    let mut changes = std::mem::take(&mut self.for_answer);
    let mut end = None;
    let mut late = Vec::new();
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
          Action::Count(name) => self.count(name),
          Action::Plugin(name) => late.push(name),
          Action::Redirect(..) | Action::Answer(_) | Action::Fetch(_) => {
            end.get_or_insert((action, found.clone()));
          }
          other => changes.push((other, found.clone())),
        }
      }
    }
    let mut reply = match end {
      // Nothing can replace a WebSocket that is open.
      Some((action, found)) if !reply.switched => {
        Box::pin(self.replace(action, &found, reply)).await
      }
      _ => reply,
    };
    let headers = reply.response.headers_mut();
    std::mem::take(&mut self.extra).add_to(reply.status, headers);
    let mut is_fixed = false;
    for (action, found) in &changes {
      match action {
        // The second time would put the prefix in front again.
        Action::FixRedirects if is_fixed => {}
        Action::FixRedirects => {
          is_fixed = true;
          let asked = self.parts.headers.get(header::HOST);
          let asked = asked.and_then(|host| host.to_str().ok());
          let Some(from) = &reply.from else { continue };
          let names: Vec<&str> = from.names.iter().map(String::as_str).chain(asked).collect();
          let location = headers
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok());
          let fixed = location.and_then(|location| fix_location(location, &names, prefix));
          if let Some(fixed) = fixed.and_then(|fixed| HeaderValue::from_str(&fixed).ok()) {
            headers.insert(header::LOCATION, fixed);
          }
        }
        Action::Cookies(change) => change_cookies(headers, change),
        Action::SecurityHeaders(rules) => add_security(rules, self.known.scheme, headers),
        Action::AnswerHeader(change) => {
          let value = change.value().map(|value| value.fill(&self.known, found));
          if !change_header(headers, change, value.as_deref()) {
            LEFT_OUT.log(&format!(
              "an answer goes without a header, {value:?} is not valid"
            ));
          }
        }
        _ => {}
      }
    }
    if reply.switched || (late.is_empty() && self.plugins.is_empty()) {
      return reply;
    }
    Box::pin(self.change_answer(late, reply)).await
  }

  /// Makes sure that `Location` leads to the gateway, also when no rule asks for it.
  pub fn fix_location(&mut self) {
    static FIX: Action = Action::FixRedirects;
    self.for_answer.push((&FIX, Found::default()));
  }

  /// Another answer instead of the one that is there.
  async fn replace(&mut self, action: &Action, found: &Found, before: Reply) -> Reply {
    let new = match action {
      Action::Redirect(to, status) => self.redirect(to, *status, found).map(Reply::own),
      Action::Answer(answer) => {
        let mut response = self.own_answer(answer, found);
        *response.status_mut() = answer.status.unwrap_or(before.status);
        Ok(Reply::own(response))
      }
      Action::Fetch(fetch) => {
        let reply = self.fetch(&fetch.pool, &fetch.path, found).await;
        reply.map(|mut reply| {
          let status = fetch.status.unwrap_or(before.status);
          *reply.response.status_mut() = status;
          reply.status = status;
          reply
        })
      }
      _ => return before,
    };
    let mut new = match new {
      Ok(new) => new,
      Err(failure) => {
        LEFT_OUT.log(&format!("an answer stays as it is: {}", failure.text));
        return before;
      }
    };
    // A client needs them to understand the status, whatever the text says.
    for name in [header::WWW_AUTHENTICATE, header::RETRY_AFTER, header::ALLOW] {
      let headers = new.response.headers_mut();
      if new.status == before.status && !headers.contains_key(&name) {
        for value in before.response.headers().get_all(&name) {
          headers.append(&name, value.clone());
        }
      }
    }
    new
  }
}

/// Reads what is left of an answer that nobody needs, unless it is long.
pub async fn drain(mut body: Body, limit: Duration) {
  let read = async {
    let mut length = 0;
    while let Some(Ok(frame)) = body.frame().await {
      length += frame.data_ref().map_or(0, Bytes::len);
      if length > SMALL {
        return;
      }
    }
  };
  let _ = timeout(limit, read).await;
}

pub fn join(path: &str, query: Option<&str>) -> Result<PathAndQuery, Failure> {
  let joined = match query {
    Some(query) => format!("{path}?{query}").try_into(),
    None => path.try_into(),
  };
  joined.map_err(|_| Failure::bad_request("the path is not valid"))
}

/// Whether a request belongs to a random part of all of them.
fn happens(share: Share) -> bool {
  share >= Share::ALL || fastrand::u32(..Share::ALL.0) < share.0
}

async fn cause(fault: &Fault) -> Result<(), Failure> {
  if !happens(fault.share) {
    return Ok(());
  }
  sleep(fault.delay).await;
  match fault.status {
    None => Ok(()),
    Some(status) => Err(Failure::new(status, "a fault on purpose")),
  }
}

/// `false` if the value can't be in a header. An empty value means no header.
fn change_header(headers: &mut HeaderMap, change: &HeaderChange, value: Option<&str>) -> bool {
  let value = match value
    .filter(|value| !value.is_empty())
    .map(HeaderValue::from_str)
  {
    None => None,
    Some(Ok(value)) => Some(value),
    Some(Err(_)) => return false,
  };
  match (change, value) {
    (HeaderChange::Set(name, _), Some(value)) => {
      take_out(headers, name);
      headers.insert(name, value);
    }
    (HeaderChange::Add(name, _), Some(value)) => {
      headers.append(name, value);
    }
    (HeaderChange::Add(..), None) => {}
    (HeaderChange::Set(name, _) | HeaderChange::Remove(name), _) => {
      take_out(headers, name);
    }
  }
  true
}

/// The other end of a connection from a trusted proxy is the proxy, so the port isn't the client's.
pub fn address_of_client(client: std::net::IpAddr, connected: SocketAddr) -> SocketAddr {
  let is_same = client == connected.ip().to_canonical();
  SocketAddr::new(client, if is_same { connected.port() } else { 0 })
}
