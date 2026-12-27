//! What rules and logs can know about a request in the lane. It is looked up when somebody asks, in
//! the bytes that the client sent, because most requests are over before anybody does.

use std::borrow::Cow;
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use httparse::Header;
use limentin_base::Name;
use limentin_config::{Field, Template};
use limentin_expression::{Facts, Found};
use limentin_http::Fields;
use limentin_request::decode;

use crate::head::{Left, Request};
use crate::{Between, Rooms};

/// What the client left behind with when it didn't wait for an answer, as NGINX logs it.
const NOBODY_THERE: u16 = 499;

/// Headers as they came.
pub struct Sent<'a>(pub &'a [Header<'a>]);

impl Fields for Sent<'_> {
  fn any(&self, name: &HeaderName, see: &mut dyn FnMut(&[u8]) -> bool) -> bool {
    let mut headers = self.0.iter();
    headers.any(|one| one.name.eq_ignore_ascii_case(name.as_str()) && see(one.value))
  }
}

/// One request. When it goes, the request is over, and the logs hear about it.
pub struct Known<'a> {
  pub rooms: &'a dyn Rooms,
  pub between: &'a Between<'a>,
  pub started: Instant,
  /// Of the protocol.
  pub version: &'static str,
  pub request: &'a Request<'a, 'a>,
  /// As they came.
  pub headers: &'a [Header<'a>],
  pub host: Cow<'a, str>,
  /// As a rule may have changed them.
  pub path: Cow<'a, str>,
  pub query: Option<Cow<'a, str>>,
  pub sent_path: Cow<'a, str>,
  pub virtual_server: &'a Name,
  pub route: Option<&'a str>,
  pub client: IpAddr,
  pub trusted: bool,
  pub scheme: &'static str,
  pub status: Option<StatusCode>,
  /// Only if something asks for them.
  pub answer_headers: Option<HeaderMap>,
  pub server: Option<String>,
  pub refusal: Option<String>,
  pub server_time: Option<Duration>,
  /// Of the body that the client got, once its head was sent.
  pub bytes: Option<u64>,
  pub finished: bool,
  pub request_id: OnceLock<String>,
  pub random: OnceLock<u32>,
}

impl Drop for Known<'_> {
  fn drop(&mut self) {
    let left = StatusCode::from_u16(NOBODY_THERE).unwrap_or_default();
    let (status, time) = (self.status.unwrap_or(left), self.started.elapsed());
    let bytes = self.bytes.unwrap_or(0);
    let name = self.virtual_server;
    if let Some(numbers) = self.rooms.numbers(name) {
      numbers.add(status, time, bytes, self.finished);
    }
    let logs = self.rooms.logs();
    if !logs.is_empty() {
      logs.write(self, Some(name));
    }
  }
}

/// The first header with this name.
pub fn find<'a>(headers: &[Header<'a>], name: &str) -> Option<&'a [u8]> {
  let mut headers = headers.iter();
  let found = headers.find(|header| header.name.eq_ignore_ascii_case(name));
  found.map(|header| header.value)
}

/// Those that stay, in the way that most libraries have them.
pub fn collect(headers: &[Header<'_>], left: Left) -> HeaderMap {
  let mut all = HeaderMap::with_capacity(headers.len());
  for (number, header) in headers.iter().enumerate() {
    if !left.has(number)
      && let Ok(name) = HeaderName::from_bytes(header.name.as_bytes())
      && let Ok(value) = HeaderValue::from_bytes(header.value)
    {
      all.append(name, value);
    }
  }
  all
}

impl Known<'_> {
  /// The key of a limiter or something like it.
  pub fn key(&self, by: &Template) -> String {
    by.fill(self, &Found::default()).into_owned()
  }

  /// Most clients speak for themselves, and then their connection knows it already.
  pub fn client_text(&self) -> Cow<'_, str> {
    if self.client == self.between.client.ip() {
      return Cow::Borrowed(&self.between.client_text);
    }
    Cow::Owned(self.client.to_string())
  }

  fn header(&self, name: &str) -> Option<Cow<'_, str>> {
    find(self.headers, name).map(String::from_utf8_lossy)
  }

  fn cookie(&self, wanted: &str) -> Option<Cow<'_, str>> {
    let is_cookie = |header: &&Header<'_>| header.name.eq_ignore_ascii_case("cookie");
    let all = self.headers.iter().filter(is_cookie);
    let mut pairs = all
      .filter_map(|header| std::str::from_utf8(header.value).ok())
      .flat_map(|value| value.split(';'))
      .filter_map(|pair| pair.trim().split_once('='));
    let found = pairs.find(|(name, _)| *name == wanted);
    found.map(|(_, value)| Cow::Borrowed(value.trim_matches('"')))
  }

  fn query_value(&self, wanted: &str) -> Option<Cow<'_, str>> {
    let pairs = self.query.as_deref()?.split('&');
    pairs
      .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
      .find(|(name, _)| decode(name) == wanted)
      .map(|(_, value)| decode(value))
  }

  fn some_query(&self) -> Option<&str> {
    self.query.as_deref().filter(|query| !query.is_empty())
  }

  fn request_id(&self) -> &str {
    self.request_id.get_or_init(|| {
      let sent = find(self.headers, "x-request-id").filter(|_| self.trusted);
      match sent.and_then(|id| std::str::from_utf8(id).ok()) {
        Some(id) if !id.is_empty() => id.to_owned(),
        _ => format!("{:032x}", fastrand::u128(..)),
      }
    })
  }
}

fn milliseconds(time: Duration) -> String {
  format!("{:.3}", time.as_secs_f64() * 1000.0)
}

impl Facts for Known<'_> {
  fn get(&self, field: &Field) -> Option<Cow<'_, str>> {
    let tls = self.between.tls;
    let identity = tls.and_then(|tls| tls.identity.as_ref());
    let yes = |is: bool| Cow::Borrowed(if is { "yes" } else { "no" });
    Some(match field {
      Field::Method => Cow::Borrowed(self.request.method.as_str()),
      Field::Host => Cow::Borrowed(&*self.host),
      Field::Path => Cow::Borrowed(&*self.path),
      Field::SentPath => Cow::Borrowed(&*self.sent_path),
      Field::VirtualServer => Cow::Borrowed(self.virtual_server.as_str()),
      Field::Route => Cow::Borrowed(self.route?),
      Field::PrivateLink => Cow::Borrowed(self.between.private_link?),
      Field::Refusal => Cow::Borrowed(self.refusal.as_deref()?),
      Field::ServerTime => Cow::Owned(milliseconds(self.server_time?)),
      Field::Duration => Cow::Owned(milliseconds(self.started.elapsed())),
      Field::BytesSent => Cow::Owned(self.bytes?.to_string()),
      Field::Finished => yes(self.finished),
      Field::Query => Cow::Borrowed(self.query.as_deref()?),
      Field::WithQuery => Cow::Owned(format!("?{}", self.some_query()?)),
      Field::AndQuery => Cow::Owned(format!("&{}", self.some_query()?)),
      Field::SentTarget => Cow::Borrowed(self.request.target),
      Field::Scheme => Cow::Borrowed(self.scheme),
      Field::Protocol => Cow::Borrowed("http"),
      Field::Version => Cow::Borrowed(self.version),
      Field::Client => self.client_text(),
      Field::Port => Cow::Owned(self.between.local.port().to_string()),
      Field::RequestId => Cow::Borrowed(self.request_id()),
      Field::Header(name) => self.header(name)?,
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
        self.rooms.look_up(field, self)?
      }
      Field::Status => match self.status {
        Some(status) => Cow::Owned(status.as_u16().to_string()),
        None => Cow::Borrowed("499"),
      },
      Field::AnswerHeader(name) => {
        let value = self.answer_headers.as_ref()?.get(name)?;
        String::from_utf8_lossy(value.as_bytes())
      }
      Field::Server => Cow::Borrowed(self.server.as_deref()?),
      // What would bring them doesn't happen in the lane, or `Plan` keeps the request out.
      _ => return None,
    })
  }
}
