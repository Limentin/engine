use std::borrow::Cow;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use bytes::Bytes;
use http::request::Parts;
use http::{HeaderMap, HeaderValue, Method, StatusCode, Version, header};
use limentin_base::{Name, Utc};
use limentin_client::Client;
use limentin_config::{Field, Share, Template};
use limentin_expression::{Facts, Found, TimePart};
use limentin_models::{Call, Report};
use limentin_observe::TraceContext;
use limentin_request::decode;
use limentin_rules::choose_part;
use serde_json::Value;

use crate::filter::Filtered;
use crate::forward::Ends;
use crate::record::request_is_over;
use crate::session::Over;
use crate::snapshot::Snapshot;

/// What rules and logs can know about a request: what the client sent, and later what the answer
/// is. When it goes, the request is over, and the logs hear about it.
pub struct Known {
  pub snapshot: Arc<Snapshot>,
  pub ends: Arc<Ends>,
  pub started: Instant,
  pub method: Method,
  pub version: Version,
  pub headers: HeaderMap,
  pub host: String,
  /// As a rule may have changed them.
  pub path: String,
  pub query: Option<String>,
  pub sent_path: String,
  pub sent_query: Option<String>,
  /// As it came.
  uri: http::Uri,
  pub virtual_server: Option<Name>,
  pub route: Option<String>,
  pub client: IpAddr,
  /// Whether a proxy that we trust sent the request.
  pub trusted: bool,
  pub scheme: &'static str,
  pub user: Option<String>,
  /// Of somebody who signed in.
  pub identity: Option<Arc<Value>>,
  /// Of an API key.
  pub plan: Option<String>,
  pub visitor: Option<String>,
  /// The name of a bot that is welcome.
  pub bot: Option<String>,
  /// What a filter for attacks thinks of it.
  pub filtered: Option<Filtered>,
  /// The body, if a rule asked for it and it is JSON.
  pub json: Option<Value>,
  pub answer: Option<Answered>,
  /// Why the gateway answered itself.
  pub refusal: Option<String>,
  pub server_time: Option<Duration>,
  /// What a request to an AI model took, and the message to a server with tools.
  pub model: Option<Arc<Report>>,
  pub tool: Option<Box<Call>>,
  /// Whether captures have to do without the bodies.
  pub is_private: bool,
  /// What a cache did for it.
  pub cache: Option<&'static str>,
  pub end: Option<End>,
  /// Of a `WebTransport` session.
  pub session: Option<Over>,
  /// Only for captures: a short body, and what the backend got.
  pub body_start: Option<Bytes>,
  pub to_backend: Option<(String, HeaderMap)>,
  /// Nobody sent it, somebody only asks what would happen.
  pub is_question: bool,
  request_id: OnceLock<String>,
  random: OnceLock<u32>,
  token: OnceLock<Option<Arc<Value>>>,
  trace: OnceLock<(TraceContext, u64)>,
}

/// How the answer reached the client.
pub struct End {
  pub bytes: u64,
  /// All of it.
  pub finished: bool,
  pub body_start: Bytes,
}

impl Drop for Known {
  fn drop(&mut self) {
    if !self.is_question {
      request_is_over(self);
    }
  }
}

/// The answer, before rules change it.
pub struct Answered {
  pub status: StatusCode,
  pub headers: HeaderMap,
  /// Nothing if the gateway answered itself.
  pub server: Option<String>,
}

impl Known {
  /// Path and query as they came, without the secrets that were for the gateway.
  pub fn sent_target(&self) -> Cow<'_, str> {
    let path = self.uri.path();
    match &self.sent_query {
      None => Cow::Borrowed(path),
      Some(query) => Cow::Owned(format!("{path}?{query}")),
    }
  }

  fn some_query(&self) -> Option<&str> {
    self.query.as_deref().filter(|query| !query.is_empty())
  }

  /// Before anybody has looked at the host and the path.
  pub fn new(snapshot: Arc<Snapshot>, ends: Arc<Ends>, parts: &Parts, client: &Client) -> Self {
    let path = parts.uri.path().to_owned();
    let query = parts.uri.query().map(str::to_owned);
    Self {
      started: Instant::now(),
      method: parts.method.clone(),
      version: parts.version,
      headers: parts.headers.clone(),
      host: String::new(),
      sent_path: path.clone(),
      sent_query: query.clone(),
      uri: parts.uri.clone(),
      path,
      query,
      virtual_server: None,
      route: None,
      client: client.address,
      trusted: client.trusted,
      scheme: scheme(&parts.headers, client, ends.tls.is_some()),
      user: None,
      identity: None,
      plan: None,
      visitor: None,
      bot: None,
      filtered: None,
      json: None,
      answer: None,
      refusal: None,
      server_time: None,
      model: None,
      tool: None,
      is_private: false,
      cache: None,
      end: None,
      session: None,
      body_start: None,
      to_backend: None,
      is_question: false,
      request_id: OnceLock::new(),
      random: OnceLock::new(),
      token: OnceLock::new(),
      trace: OnceLock::new(),
      snapshot,
      ends,
    }
  }

  /// Our own step in the trace of the request, and the one before it.
  pub fn trace(&self) -> (TraceContext, u64) {
    *self.trace.get_or_init(|| {
      let share = self.snapshot.config.traces.as_ref();
      let share = share.map_or(Share(0), |traces| traces.share);
      let sent = TraceContext::of(&self.headers, self.trusted, share);
      (sent.child(), sent.span)
    })
  }

  /// The key of a table, a counter or something like it.
  pub fn key(&self, by: &Template) -> String {
    by.fill(self, &Found::default()).into_owned()
  }

  fn first<'b>(headers: &'b HeaderMap, name: &str) -> Option<Cow<'b, str>> {
    headers
      .get(name)
      .map(|value| String::from_utf8_lossy(value.as_bytes()))
  }

  pub fn cookie(&self, wanted: &str) -> Option<Cow<'_, str>> {
    self
      .headers
      .get_all(header::COOKIE)
      .iter()
      .filter_map(|value| std::str::from_utf8(value.as_bytes()).ok())
      .flat_map(|value| value.split(';'))
      .filter_map(|pair| pair.trim().split_once('='))
      .find(|(name, _)| *name == wanted)
      .map(|(_, value)| Cow::Borrowed(value.trim_matches('"')))
  }

  fn query_value(&self, wanted: &str) -> Option<Cow<'_, str>> {
    let pairs = self.query.as_deref()?.split('&');
    pairs
      .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
      .find(|(name, _)| decode(name) == wanted)
      .map(|(_, value)| decode(value))
  }

  pub fn request_id(&self) -> &str {
    self.request_id.get_or_init(|| {
      let sent = self.headers.get("x-request-id").filter(|_| self.trusted);
      match sent.and_then(|id| id.to_str().ok()) {
        Some(id) if !id.is_empty() => id.to_owned(),
        _ => format!("{:032x}", fastrand::u128(..)),
      }
    })
  }

  /// What a token says whose signature is good. Before, rules only see what it claims.
  pub fn believe(&mut self, claims: Arc<Value>) {
    self.token = OnceLock::from(Some(claims));
  }

  fn token(&self) -> Option<&Value> {
    let read = || {
      let value = self.headers.get(header::AUTHORIZATION)?.to_str().ok()?;
      let (scheme, token) = value.split_once(' ')?;
      let claims = token.trim().split('.').nth(1)?;
      let claims = BASE64_URL_SAFE_NO_PAD.decode(claims).ok()?;
      let is_token = scheme.eq_ignore_ascii_case("bearer");
      serde_json::from_slice(&claims)
        .ok()
        .filter(|_| is_token)
        .map(Arc::new)
    };
    self.token.get_or_init(read).as_deref()
  }
}

impl Facts for Known {
  fn get(&self, field: &Field) -> Option<Cow<'_, str>> {
    let tls = self.ends.tls.as_ref();
    let identity = tls.and_then(|tls| tls.identity.as_ref());
    let yes = |is: bool| Cow::Borrowed(if is { "yes" } else { "no" });
    let number = |number: &AtomicU64| Cow::Owned(number.load(Ordering::Relaxed).to_string());
    let value = match field {
      Field::Method => Cow::Borrowed(self.method.as_str()),
      Field::Host => Cow::Borrowed(self.host.as_str()),
      Field::Path => Cow::Borrowed(self.path.as_str()),
      Field::SentPath => Cow::Borrowed(self.sent_path.as_str()),
      Field::VirtualServer => Cow::Borrowed(self.virtual_server.as_ref()?.as_str()),
      Field::Route => Cow::Borrowed(self.route.as_deref()?),
      Field::TraceId => Cow::Owned(format!("{:032x}", self.trace().0.trace)),
      Field::Visitor => Cow::Borrowed(self.visitor.as_deref()?),
      Field::PrivateLink => Cow::Borrowed(self.ends.private_link.as_deref()?),
      Field::Refusal => Cow::Borrowed(self.refusal.as_deref()?),
      Field::Cache => Cow::Borrowed(self.cache?),
      Field::ServerTime => Cow::Owned(milliseconds(self.server_time?)),
      Field::Duration => Cow::Owned(milliseconds(self.started.elapsed())),
      Field::BytesSent => Cow::Owned(self.end.as_ref()?.bytes.to_string()),
      Field::Finished => yes(self.end.as_ref().is_some_and(|end| end.finished)),
      Field::Query => Cow::Borrowed(self.query.as_deref()?),
      Field::WithQuery => Cow::Owned(format!("?{}", self.some_query()?)),
      Field::AndQuery => Cow::Owned(format!("&{}", self.some_query()?)),
      Field::SentTarget => self.sent_target(),
      Field::Scheme => Cow::Borrowed(self.scheme),
      Field::Protocol => Cow::Borrowed("http"),
      // Nobody counts the body of a request.
      Field::BytesReceived => number(&self.session.as_ref()?.numbers.bytes_from_client),
      Field::SessionStreams => number(&self.session.as_ref()?.numbers.streams),
      Field::SessionDatagrams => number(&self.session.as_ref()?.numbers.datagrams),
      Field::SessionLost => number(&self.session.as_ref()?.numbers.lost_datagrams),
      Field::SessionEnd => Cow::Borrowed(self.session.as_ref()?.reason()),
      // They come with the end of a call, or are about forward proxies, devices and DNS.
      Field::CallId
      | Field::CallPackets
      | Field::CallLost
      | Field::CallLate
      | Field::CallJitter
      | Field::CallClientTime
      | Field::CallServerTime
      | Field::CallEnd
      | Field::DestinationPort
      | Field::MqttClient
      | Field::MqttVersion
      | Field::MqttGroup
      | Field::MqttEnd
      | Field::DnsName
      | Field::DnsType
      | Field::DnsClient
      | Field::DnsAnswer
      | Field::DnsFrom => return None,
      Field::Version => Cow::Borrowed(match self.version {
        Version::HTTP_3 => "3",
        Version::HTTP_2 => "2",
        Version::HTTP_10 => "1.0",
        _ => "1.1",
      }),
      Field::Client => Cow::Owned(self.client.to_string()),
      Field::Port => Cow::Owned(self.ends.local.port().to_string()),
      Field::RequestId => Cow::Borrowed(self.request_id()),
      Field::User => Cow::Borrowed(self.user.as_deref()?),
      Field::Header(name) => Self::first(&self.headers, name)?,
      Field::QueryValue(name) => self.query_value(name)?,
      Field::Cookie(name) => self.cookie(name)?,
      Field::TlsVersion => Cow::Borrowed(tls?.version),
      Field::TlsHost => Cow::Borrowed(tls?.host.as_deref()?),
      Field::TlsAlpn => Cow::Borrowed(tls?.alpn.as_deref()?),
      Field::TlsPostQuantum => yes(tls?.post_quantum),
      Field::TlsClientSubject => Cow::Borrowed(identity?.subject.as_str()),
      Field::TlsClientSerial => Cow::Borrowed(identity?.serial.as_str()),
      Field::TlsClientName => Cow::Borrowed(identity?.name.as_deref()?),
      Field::Random => Cow::Owned(self.random.get_or_init(|| fastrand::u32(..)).to_string()),
      Field::Time(_) | Field::Table(_) | Field::Split(_) | Field::Counter(_) => {
        look_up(&self.snapshot, field, self)?
      }
      Field::Json(path) => inside(self.json.as_ref()?, path)?,
      Field::Identity(path) => inside(self.identity.as_ref()?, path)?,
      Field::Bot => Cow::Borrowed(self.bot.as_deref()?),
      Field::FilterResult => Cow::Borrowed(self.filtered.as_ref()?.verdict.name()),
      Field::FilterScore => Cow::Owned(self.filtered.as_ref()?.score.to_string()),
      Field::FilterRules => Cow::Borrowed(self.filtered.as_ref()?.rules.as_str()),
      Field::AiModel
      | Field::AiTarget
      | Field::AiProvider
      | Field::AiInput
      | Field::AiCached
      | Field::AiOutput
      | Field::AiCost
      | Field::AiFirstWord => Cow::Owned(self.model.as_ref()?.get(field)?),
      Field::McpMethod => Cow::Borrowed(self.tool.as_ref()?.method.as_str()),
      Field::McpName => Cow::Borrowed(self.tool.as_ref()?.name.as_deref()?),
      Field::ApiPlan => Cow::Borrowed(self.plan.as_deref()?),
      Field::Token(path) => inside(self.token()?, path)?,
      Field::Status => match &self.answer {
        Some(answer) => Cow::Owned(answer.status.as_u16().to_string()),
        // The client left before there was one. NGINX uses this number for it too.
        None => Cow::Borrowed("499"),
      },
      Field::AnswerHeader(name) => Self::first(&self.answer.as_ref()?.headers, name)?,
      Field::Server => Cow::Borrowed(self.answer.as_ref()?.server.as_deref()?),
    };
    Some(value)
  }
}

/// What doesn't depend on whether it is about a request or a connection, except for the key.
pub fn look_up<'a>(
  snapshot: &'a Snapshot,
  field: &Field,
  facts: &impl Facts,
) -> Option<Cow<'a, str>> {
  let key = |by: &Template| by.fill(facts, &Found::default()).into_owned();
  Some(match field {
    Field::Time(part) => {
      let now = Utc::now();
      match part {
        TimePart::Hour => Cow::Owned(now.hour().to_string()),
        TimePart::Minute => Cow::Owned(now.minute().to_string()),
        TimePart::Weekday => Cow::Borrowed(now.weekday()),
        TimePart::Date => Cow::Owned(now.date()),
        TimePart::Stamp => Cow::Owned(now.stamp()),
        TimePart::Unix => Cow::Owned(now.unix()),
      }
    }
    Field::Table(name) => {
      let tables = snapshot.tables();
      Cow::Owned(tables.find(name, &key(tables.key(name)?))?)
    }
    Field::Split(name) => {
      let mut splits = snapshot.config.splits.iter();
      let split = splits.find(|split| split.name == *name)?;
      Cow::Borrowed(choose_part(split, &key(&split.by))?)
    }
    Field::Counter(name) => {
      let mut counters = snapshot.config.counters.iter();
      let counter = counters.find(|counter| counter.name == *name)?;
      let count = snapshot
        .counts
        .read(name, &key(&counter.by), Instant::now());
      Cow::Owned(count.to_string())
    }
    _ => return None,
  })
}

/// What the client used, which a trusted proxy in front of us knows better.
fn scheme(headers: &HeaderMap, client: &Client, tls: bool) -> &'static str {
  let named = headers.get("x-forwarded-proto").filter(|_| client.trusted);
  match named.map(HeaderValue::as_bytes) {
    Some(b"https") => "https",
    Some(b"http") => "http",
    _ if tls => "https",
    _ => "http",
  }
}

pub fn milliseconds(time: Duration) -> String {
  format!("{:.3}", time.as_secs_f64() * 1000.0)
}

/// `user.roles.0` in `{"user": {"roles": ["admin"]}}`
fn inside<'a>(value: &'a Value, path: &[String]) -> Option<Cow<'a, str>> {
  let step = |value: &'a Value, step: &String| match value {
    Value::Array(list) => list.get(step.parse::<usize>().ok()?),
    other => other.get(step),
  };
  match path.iter().try_fold(value, step)? {
    Value::Null => None,
    Value::String(text) => Some(Cow::Borrowed(text)),
    other => Some(Cow::Owned(other.to_string())),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn reads_values_of_json() {
    let json = serde_json::json!({ "user": { "roles": ["admin", 7], "x": null } });
    let get = |path: &str| {
      let path: Vec<String> = path.split('.').map(str::to_owned).collect();
      inside(&json, &path).map(Cow::into_owned)
    };
    assert_eq!(get("user.roles.0").as_deref(), Some("admin"));
    assert_eq!(get("user.roles.1").as_deref(), Some("7"));
    assert_eq!(get("user.x"), None);
    assert_eq!(get("user.roles.admin"), None);
  }
}
