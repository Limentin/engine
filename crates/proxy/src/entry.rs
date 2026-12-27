//! The rules about who may come in, and what the gateway shows to a backend.

use std::sync::{Arc, LazyLock};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode, header};
use limentin_access::{
  BadLink, Counts, Go, Here, Left, NoEntry, NotGood, Refusal, Shown, SignIn, check_link, cors,
  is_from_here,
};
use limentin_base::{Name, QuietLog};
use limentin_config::{
  Cors, Field, Origin, Period, SecurityHeaders, SignedLink, Template, VirtualServer,
};
use limentin_expression::Found;
use limentin_http::{full, take_out};
use limentin_request::decode;

use crate::reply::{Failure, Reply, plain_answer};
use crate::visit::Visit;

const API_KEY: HeaderName = HeaderName::from_static("x-api-key");
const DPOP: HeaderName = HeaderName::from_static("dpop");
const FETCH_MODE: HeaderName = HeaderName::from_static("sec-fetch-mode");
const RATE_LIMIT: HeaderName = HeaderName::from_static("ratelimit");
const RATE_LIMIT_POLICY: HeaderName = HeaderName::from_static("ratelimit-policy");

/// What a provider sends when it says that somebody signed out.
const LARGEST_FORM: usize = 64 * 1024;
/// Pages that a browser may try to sign in for at the same time. Each needs a cookie.
const ATTEMPTS: usize = 5;

static UNABLE: LazyLock<QuietLog> = LazyLock::new(QuietLog::default);

/// Headers for the answer, whoever gives it.
#[derive(Default)]
pub struct Extra {
  headers: HeaderMap,
  /// Only the gateway says which websites may read the answers.
  has_cors: bool,
  /// What an application said about a file that it left to the gateway.
  about_file: HeaderMap,
}

impl Extra {
  pub fn is_empty(&self) -> bool {
    self.headers.is_empty() && !self.has_cors && self.about_file.is_empty()
  }

  /// Takes over what counts for the client when the answer comes from somewhere else.
  pub fn hand_on(&mut self, answer: &HeaderMap) {
    for name in [
      header::CONTENT_TYPE,
      header::CONTENT_DISPOSITION,
      header::CACHE_CONTROL,
      header::EXPIRES,
    ] {
      if let Some(value) = answer.get(&name) {
        self.about_file.insert(name, value.clone());
      }
    }
    for cookie in answer.get_all(header::SET_COOKIE) {
      self.headers.append(header::SET_COOKIE, cookie.clone());
    }
  }

  pub fn add_to(self, status: StatusCode, answer: &mut HeaderMap) {
    if !status.is_client_error() && !status.is_server_error() {
      answer.extend(self.about_file);
    }
    if self.has_cors {
      for name in [
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
        header::ACCESS_CONTROL_ALLOW_METHODS,
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        header::ACCESS_CONTROL_MAX_AGE,
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
      ] {
        answer.remove(name);
      }
    }
    for (name, value) in &self.headers {
      if *name == header::VARY || *name == header::SET_COOKIE {
        answer.append(name, value.clone());
      } else {
        answer.insert(name, value.clone());
      }
    }
  }
}

/// An answer that has one of them already knows better.
pub fn add_security(rules: &SecurityHeaders, scheme: &str, headers: &mut HeaderMap) {
  for (name, value) in &rules.always {
    headers.entry(name).or_insert_with(|| value.clone());
  }
  if let Some(value) = rules.https_only.as_ref().filter(|_| scheme == "https") {
    let name = header::STRICT_TRANSPORT_SECURITY;
    headers.entry(name).or_insert_with(|| value.clone());
  }
}

fn unauthorized(text: impl Into<String>, way: &str) -> Failure {
  let mut failure = Failure::new(StatusCode::UNAUTHORIZED, text);
  if let Ok(way) = HeaderValue::from_str(way) {
    failure.headers.insert(header::WWW_AUTHENTICATE, way);
  }
  failure
}

fn unable(name: &Name, error: &str) -> Failure {
  UNABLE.error(&format!("{name}: nobody can say who may pass: {error}"));
  let text = "nobody can say now whether you may pass";
  Failure::new(StatusCode::SERVICE_UNAVAILABLE, text)
}

fn go(go: Go) -> Reply {
  let mut response = Response::new(full(""));
  *response.status_mut() = StatusCode::SEE_OTHER;
  let headers = response.headers_mut();
  for cookie in go.cookies {
    if let Ok(cookie) = HeaderValue::from_str(&cookie) {
      headers.append(header::SET_COOKIE, cookie);
    }
  }
  match HeaderValue::from_str(&go.to) {
    Ok(to) => drop(headers.insert(header::LOCATION, to)),
    Err(_) => drop(headers.insert(header::LOCATION, HeaderValue::from_static("/"))),
  }
  never_keep(headers);
  Reply::own(response)
}

fn never_keep(headers: &mut HeaderMap) {
  headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

/// Takes a value out of a query.
fn without(query: &mut Option<String>, name: &str) {
  let Some(old) = query else { return };
  // It was found by its decoded name.
  let is_other = |pair: &&str| pair.split('=').next().is_none_or(|one| decode(one) != name);
  let rest: Vec<&str> = old.split('&').filter(is_other).collect();
  *query = Some(rest.join("&")).filter(|rest| !rest.is_empty());
}

impl<'a> Visit<'a> {
  /// Tells browsers which websites may read the answer. Their question whether they may is
  /// answered here, because it never has a password or a cookie with it.
  pub fn cors(&mut self, rules: &Cors) -> Option<Reply> {
    let said = cors(rules, &self.known.method, &self.known.headers);
    self.extra.has_cors = true;
    self.extra.headers.extend(said.headers);
    said.is_question.then(|| {
      let mut response = Response::new(full(""));
      *response.status_mut() = StatusCode::NO_CONTENT;
      Reply::own(response)
    })
  }

  pub fn csrf(&self, trusted: &[Origin]) -> Result<(), Failure> {
    let opens = self.way.websocket;
    if is_from_here(&self.known.method, &self.parts.headers, opens, trusted) {
      return Ok(());
    }
    let text = "another website sent this";
    Err(Failure::new(StatusCode::FORBIDDEN, text))
  }

  pub fn check_link(&mut self, link: &SignedLink, found: &Found) -> Result<(), Failure> {
    let refused = |text: &str| Failure::new(StatusCode::FORBIDDEN, text);
    let known = &mut self.known;
    if !matches!(known.method, Method::GET | Method::HEAD) {
      return Err(refused("a link is only good for reading"));
    }
    let whom = link.whom.as_ref();
    let whom = whom.map(|whom| whom.fill(known, found).into_owned());
    let secret = self.snapshot.access.link_secret(&link.secret_file);
    let secret = secret.ok_or_else(|| refused("this link is not good"))?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = now.unwrap_or_default().as_secs();
    let query = known.sent_query.as_deref();
    let whom = whom.unwrap_or_default();
    let rest = check_link(secret.as_bytes(), &known.sent_path, query, &whom, now);
    let rest = rest.map_err(|why| {
      refused(match why {
        BadLink::Wrong => "this link is not good",
        BadLink::Expired => "this link has expired",
      })
    })?;
    // Neither the backend nor the cache has to know them.
    if known.query == known.sent_query {
      known.query.clone_from(&rest);
    }
    known.sent_query = rest;
    Ok(())
  }

  /// A value that the client shows, and the backend doesn't get.
  fn take_secret(&mut self, from: Option<&Template>, usual: &HeaderName) -> Option<String> {
    let value = match from {
      Some(from) => from.fill(&self.known, &Found::default()).into_owned(),
      None => {
        let mut all = self.known.headers.get_all(usual).iter();
        // Two of them could mean different things to different servers.
        let one = all.next().filter(|_| all.next().is_none())?;
        one.to_str().ok()?.to_owned()
      }
    };
    let used = Field::Header(usual.as_str().to_owned());
    let fields = from.into_iter().flat_map(Template::fields);
    for field in fields.chain(from.is_none().then_some(&used)) {
      match field {
        Field::Header(name) => {
          self.parts.headers.remove(name);
          if let Some(before) = &mut self.before {
            before.remove(name);
          }
        }
        Field::QueryValue(name) => {
          without(&mut self.known.query, name);
          without(&mut self.known.sent_query, name);
        }
        _ => {}
      }
    }
    Some(value).filter(|value| !value.is_empty())
  }

  pub fn check_api_key(&mut self, name: &Name) -> Result<(), Failure> {
    let missing = || Failure::new(StatusCode::INTERNAL_SERVER_ERROR, "no keys");
    let keys = self
      .snapshot
      .access
      .api_keys
      .get(name)
      .ok_or_else(missing)?;
    let key = self.take_secret(keys.it.config.from.as_ref(), &API_KEY);
    let way = format!("ApiKey realm=\"{name}\"");
    let Some(key) = key else {
      Counts::add(&keys.counts.refused);
      return Err(unauthorized("a key, please", &way));
    };
    let key = key.strip_prefix("Bearer ").unwrap_or(&key);
    let Some(holder) = keys.it.find(key) else {
      Counts::add(&keys.counts.refused);
      return Err(unauthorized("nobody has this key", &way));
    };
    self.known.user = Some(holder.name.clone());
    self.known.plan.clone_from(&holder.plan);
    let left = keys.it.take(holder, SystemTime::now());
    if let (Some(left), Some(plan)) = (left, &holder.plan) {
      let per = keys.it.quota(holder).map(|quota| quota.per);
      for (name, value) in tell_quota(plan, left, per) {
        if let Ok(value) = HeaderValue::from_str(&value) {
          self.extra.headers.insert(name, value);
        }
      }
      if left.is_over {
        Counts::add(&keys.counts.refused);
        let text = "the quota of this key is used up";
        let mut failure = Failure::new(StatusCode::TOO_MANY_REQUESTS, text);
        let again = HeaderValue::from(left.seconds);
        failure.headers.insert(header::RETRY_AFTER, again);
        return Err(failure);
      }
    }
    Counts::add(&keys.counts.good);
    Ok(())
  }

  pub async fn check_token(&mut self, name: &Name) -> Result<(), Failure> {
    let missing = || Failure::new(StatusCode::INTERNAL_SERVER_ERROR, "no keys");
    let part = self.snapshot.access.tokens.get(name).ok_or_else(missing)?;
    let known = &self.known;
    let sent = match &part.it.config.from {
      Some(from) => Some(from.fill(known, &Found::default()).into_owned()),
      None => {
        let mut all = known.headers.get_all(header::AUTHORIZATION).iter();
        let one = all.next().filter(|_| all.next().is_none());
        one.and_then(|one| one.to_str().ok()).map(str::to_owned)
      }
    };
    let (scheme, token) = match sent.as_deref().map(|sent| sent.split_once(' ')) {
      Some(Some((scheme, token))) => (scheme, token.trim()),
      // Only elsewhere it may stand alone.
      Some(None) if part.it.config.from.is_some() => ("Bearer", sent.as_deref().unwrap_or("")),
      _ => ("", ""),
    };
    let is_dpop = scheme.eq_ignore_ascii_case("dpop");
    if token.is_empty() || !(is_dpop || scheme.eq_ignore_ascii_case("bearer")) {
      Counts::add(&part.counts.refused);
      return Err(unauthorized("a token, please", "Bearer"));
    }
    let mut proofs = known.headers.get_all(DPOP).iter();
    let proof = proofs.next().filter(|_| proofs.next().is_none());
    let tls = known.ends.tls.as_ref();
    let certificate = tls.and_then(|tls| tls.client.as_ref()?.to_str().ok());
    let certificate =
      certificate.and_then(|text| BASE64_STANDARD.decode(text.trim_matches(':')).ok());
    let here = self.here();
    let address = format!("{}://{}{}", here.scheme, here.host, self.parts.uri.path());
    let shown = Shown {
      proof: proof.and_then(|proof| proof.to_str().ok()),
      certificate: certificate.as_deref(),
      method: known.method.as_str(),
      address: &address,
    };
    let checked = part.it.check(token, &shown).await;
    let checked = checked.and_then(|good| {
      let holder = good.claims.get("cnf").and_then(|holder| holder.get("jkt"));
      if is_dpop && holder.is_none() {
        return Err(Refusal::Holder.into());
      }
      Ok(good)
    });
    match checked {
      Ok(good) => {
        Counts::add(&part.counts.good);
        self.known.user = good.user;
        self.known.believe(Arc::new(good.claims));
        Ok(())
      }
      Err(NotGood::Unable(error)) => {
        Counts::add(&part.counts.unable);
        Err(unable(name, &error))
      }
      Err(NotGood::Refused(refusal)) => {
        Counts::add(&part.counts.refused);
        let is_proof = matches!(refusal, Refusal::Proof | Refusal::Replayed);
        let (way, error) = if is_proof {
          ("DPoP", "invalid_dpop_proof")
        } else {
          ("Bearer", "invalid_token")
        };
        let way = format!("{way} error=\"{error}\", error_description=\"{refusal}\"");
        Err(unauthorized(
          format!("the token is not good: {refusal}"),
          &way,
        ))
      }
    }
  }

  fn here(&self) -> Here<'_> {
    let host = self.parts.headers.get(header::HOST);
    Here {
      scheme: self.known.scheme,
      host: host
        .and_then(|host| host.to_str().ok())
        .unwrap_or(&self.known.host),
    }
  }

  /// Whoever has the cookie of a session has the session, so no backend gets it.
  fn hide_cookies(&mut self, sign_in: &SignIn) {
    let all = [Some(&mut self.parts.headers), self.before.as_mut()];
    for headers in all.into_iter().flatten() {
      // A value can have any bytes in it, and there can be more than one header.
      let is_theirs = |pair: &&[u8]| {
        let name = pair.split(|byte| *byte == b'=').next();
        let name = std::str::from_utf8(name.unwrap_or_default().trim_ascii());
        !name.is_ok_and(|name| sign_in.is_ours(name))
      };
      let all = headers.get_all(header::COOKIE).iter();
      let all = all.flat_map(|sent| sent.as_bytes().split(|byte| *byte == b';'));
      let rest: Vec<&[u8]> = all.filter(is_theirs).map(<[u8]>::trim_ascii).collect();
      match HeaderValue::from_bytes(&rest.join(&b"; "[..])) {
        Ok(rest) if !rest.is_empty() => drop(headers.insert(header::COOKIE, rest)),
        _ => drop(headers.remove(header::COOKIE)),
      }
    }
  }

  pub async fn check_sign_in(
    &mut self,
    name: &Name,
    optional: bool,
  ) -> Result<Option<Reply>, Failure> {
    let missing = || Failure::new(StatusCode::INTERNAL_SERVER_ERROR, "no sign-in");
    let part = self
      .snapshot
      .access
      .sign_ins
      .get(name)
      .ok_or_else(missing)?;
    let id = self.known.cookie(&part.it.session_cookie(self.here()));
    let id = id.map(std::borrow::Cow::into_owned);
    let who = match &id {
      Some(id) => {
        if let Some(others) = self.snapshot.others.get()
          && let Some(due) = part.it.due(id)
        {
          others.renew(name, due).await;
        }
        part.it.who(id).await
      }
      None => None,
    };
    if let Some(who) = who {
      Counts::add(&part.counts.good);
      self.known.user = who.user;
      self.known.identity = Some(who.claims);
      let token = who.token.filter(|_| part.it.config.passes_token);
      if let Some(token) = token
        && let Ok(mut value) = HeaderValue::from_str(&format!("Bearer {token}"))
      {
        value.set_sensitive(true);
        self.parts.headers.insert(header::AUTHORIZATION, value);
      }
      return Ok(None);
    }
    if optional {
      return Ok(None);
    }
    Counts::add(&part.counts.refused);
    if !self.shows_a_page() {
      // A script can't follow a redirect to another website.
      let mut failure = Failure::new(StatusCode::UNAUTHORIZED, "sign in first");
      never_keep(&mut failure.headers);
      return Err(failure);
    }
    let page = self.parts.uri.path_and_query();
    let page = page.map_or("/", |page| page.as_str());
    let here = self.here();
    match part.it.begin(here, page).await {
      Ok(mut to) => {
        let old = self.attempts(&part.it);
        if old.len() >= ATTEMPTS {
          let old = old.iter().map(|name| SignIn::forget(here, name));
          to.cookies.splice(..0, old);
        }
        Ok(Some(go(to)))
      }
      Err(NoEntry::Refused(error) | NoEntry::Unable(error)) => {
        Counts::add(&part.counts.unable);
        Err(unable(name, &error))
      }
    }
  }

  /// The cookies of pages that this browser tried to sign in for.
  fn attempts(&self, sign_in: &SignIn) -> Vec<String> {
    let session = sign_in.session_cookie(self.here());
    let all = self.known.headers.get_all(header::COOKIE).iter();
    let all = all.filter_map(|value| value.to_str().ok());
    let names = all.flat_map(|value| value.split(';'));
    let names = names.filter_map(|pair| Some(pair.split_once('=')?.0.trim()));
    let ours = names.filter(|name| *name != session && sign_in.is_ours(name));
    ours.map(str::to_owned).collect()
  }

  /// Whether a person waits for a page, and not a script for data.
  fn shows_a_page(&self) -> bool {
    let known = &self.known;
    if known.method != Method::GET || self.way.websocket {
      return false;
    }
    match known.headers.get(FETCH_MODE) {
      Some(mode) => mode == "navigate",
      None => known.headers.get_all(header::ACCEPT).iter().any(|kinds| {
        kinds
          .to_str()
          .is_ok_and(|kinds| kinds.contains("text/html"))
      }),
    }
  }

  /// The addresses that a sign-in needs on the host of the application.
  pub async fn sign_in_page(&mut self, server: &VirtualServer) -> Option<Result<Reply, Failure>> {
    for part in self.snapshot.access.of_server(&server.name) {
      self.hide_cookies(&part.it);
    }
    for part in self.snapshot.access.of_server(&server.name) {
      let start = self.known.path.strip_prefix(&part.it.config.path);
      let Some(page) = start.and_then(|rest| rest.strip_prefix('/')) else {
        continue;
      };
      let page = page.to_owned();
      return Some(self.serve_page(&part.it, &part.counts, &page).await);
    }
    None
  }

  async fn serve_page(
    &mut self,
    sign_in: &SignIn,
    counts: &Counts,
    page: &str,
  ) -> Result<Reply, Failure> {
    let name = &sign_in.config.name;
    let method = self.known.method.clone();
    let session = |visit: &Self| {
      let id = visit.known.cookie(&sign_in.session_cookie(visit.here()));
      id.map(std::borrow::Cow::into_owned)
    };
    match (page, method) {
      ("done", Method::GET) => {
        let query = self.known.sent_query.clone().unwrap_or_default();
        let cookie = |name: &str| self.known.cookie(name).map(std::borrow::Cow::into_owned);
        match sign_in.finish(self.here(), &query, cookie).await {
          Ok(to) => {
            self.snapshot.settle().await;
            Ok(go(to))
          }
          Err(NoEntry::Unable(error)) => {
            Counts::add(&counts.unable);
            Err(unable(name, &error))
          }
          Err(NoEntry::Refused(text)) => {
            // Somebody who went back in the browser is in already.
            if let Some(id) = session(self)
              && sign_in.who(&id).await.is_some()
            {
              return Ok(go(Go {
                to: "/".to_owned(),
                cookies: Vec::new(),
              }));
            }
            Counts::add(&counts.refused);
            let mut failure = Failure::new(StatusCode::FORBIDDEN, text);
            never_keep(&mut failure.headers);
            Err(failure)
          }
        }
      }
      ("out", Method::GET | Method::POST) => {
        // Or any website could sign its visitors out with a picture.
        if !is_from_here(&Method::POST, &self.parts.headers, false, &[]) {
          let text = "another website sent this";
          return Err(Failure::new(StatusCode::FORBIDDEN, text));
        }
        let id = session(self);
        let to = sign_in.out(self.here(), id.as_deref()).await;
        self.snapshot.settle().await;
        Ok(go(to))
      }
      ("bye", Method::GET | Method::HEAD) => {
        let mut response = plain_answer("You are signed out.\n".to_owned());
        let headers = response.headers_mut();
        let text = HeaderValue::from_static("text/plain; charset=utf-8");
        headers.insert(header::CONTENT_TYPE, text);
        never_keep(headers);
        Ok(Reply::own(response))
      }
      ("back-channel", Method::POST) => {
        let bad = |text: &str| Failure::new(StatusCode::BAD_REQUEST, text);
        let form = self.read_ahead(LARGEST_FORM).await?;
        let form = form.ok_or_else(|| bad("the form is too long"))?;
        let form = std::str::from_utf8(&form).map_err(|_| bad("this is no form"))?;
        match sign_in.hear_out(form).await {
          Ok(_) => {
            self.snapshot.settle().await;
            let mut response = Response::new(full(""));
            never_keep(response.headers_mut());
            Ok(Reply::own(response))
          }
          Err(NotGood::Refused(refusal)) => Err(bad(&format!("the token is not good: {refusal}"))),
          Err(NotGood::Unable(error)) => Err(unable(name, &error)),
        }
      }
      ("done" | "out" | "bye" | "back-channel", _) => {
        let text = "not with this method";
        Err(Failure::new(StatusCode::METHOD_NOT_ALLOWED, text))
      }
      _ => Err(Failure::new(
        StatusCode::NOT_FOUND,
        "nothing is served here",
      )),
    }
  }

  /// What the backend gets of ours. It comes last, so that no log, no capture and no key of a cache
  /// has it.
  pub async fn show_credentials(&mut self) -> Result<(), Failure> {
    match self.credentials {
      Some(name) => add_credentials(self.snapshot, name, &mut self.parts.headers).await,
      None => Ok(()),
    }
  }
}

pub async fn add_credentials(
  snapshot: &crate::snapshot::Snapshot,
  name: &Name,
  headers: &mut HeaderMap,
) -> Result<(), Failure> {
  let missing = || Failure::new(StatusCode::INTERNAL_SERVER_ERROR, "no credentials");
  let part = snapshot.access.credentials.get(name).ok_or_else(missing)?;
  let value = part.it.value().await.map_err(|error| {
    UNABLE.error(&format!("credentials {name}: {error}"));
    let text = "the gateway can't get in at the backend now";
    Failure::new(StatusCode::BAD_GATEWAY, text)
  })?;
  take_out(headers, &part.it.config.header);
  headers.insert(&part.it.config.header, value);
  Ok(())
}

/// What is left of a quota, as `draft-ietf-httpapi-ratelimit-headers` writes it.
fn tell_quota(plan: &str, left: Left, per: Option<Period>) -> [(HeaderName, String); 2] {
  let plan = plan.replace(['"', '\\'], "");
  let window = match per {
    Some(Period::Minute) => ";w=60",
    Some(Period::Hour) => ";w=3600",
    Some(Period::Day) => ";w=86400",
    // They aren't all as long.
    Some(Period::Month) | None => "",
  };
  let Left {
    quota,
    requests,
    seconds,
    ..
  } = left;
  [
    (RATE_LIMIT, format!("\"{plan}\";r={requests};t={seconds}")),
    (RATE_LIMIT_POLICY, format!("\"{plan}\";q={quota}{window}")),
  ]
}
