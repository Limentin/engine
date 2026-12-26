//! What the cache asks of whoever can reach the server, and what it answers.

use std::error::Error;
use std::future::Future;
use std::time::SystemTime;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use http_body_util::combinators::UnsyncBoxBody;
use limentin_request::read_date;

pub type Body = UnsyncBoxBody<Bytes, Box<dyn Error + Send + Sync>>;

/// The way to the server for one address.
pub trait Source: Clone + Send + Sync + 'static {
  /// Why there is no answer. All clients who wait get the same.
  type Trouble: Clone + Send + Sync + 'static;
  /// What belongs to an answer that goes straight to a client.
  type More: Send + 'static;

  /// Sends a `GET` with these headers.
  fn ask(
    &self,
    headers: HeaderMap,
  ) -> impl Future<Output = Result<Fetched<Self::More>, Self::Trouble>> + Send;
}

pub struct Fetched<M> {
  pub response: Response<Body>,
  /// What the server may call itself in a `Location`.
  pub names: Vec<String>,
  pub more: M,
}

/// Where an answer comes from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum How {
  /// It was there.
  Hit,
  /// It was there, and the server said that it is still right.
  Revalidated,
  /// It is old, and a new one is on its way.
  Updating,
  /// It is old, but the server has nothing better.
  Stale,
  /// Somebody else had asked for it already.
  Shared,
  /// It was old, and the server has a new one.
  Expired,
  Miss,
  /// Nobody else may get it, or it's too long.
  Pass,
}

impl How {
  pub const ALL: [Self; 8] = [
    Self::Hit,
    Self::Revalidated,
    Self::Updating,
    Self::Stale,
    Self::Shared,
    Self::Expired,
    Self::Miss,
    Self::Pass,
  ];

  #[must_use]
  pub fn name(self) -> &'static str {
    match self {
      Self::Hit => "hit",
      Self::Revalidated => "revalidated",
      Self::Updating => "updating",
      Self::Stale => "stale",
      Self::Shared => "shared",
      Self::Expired => "expired",
      Self::Miss => "miss",
      Self::Pass => "pass",
    }
  }

  /// For the header `Cache-Status` (RFC 9211), after the name of the cache.
  #[must_use]
  pub fn status(self) -> &'static str {
    match self {
      Self::Hit | Self::Updating => "; hit",
      Self::Revalidated => "; fwd=stale; fwd-status=304",
      Self::Stale => "; hit; detail=error",
      Self::Shared => "; fwd=uri-miss; collapsed",
      Self::Expired => "; fwd=stale; stored",
      Self::Miss => "; fwd=uri-miss; stored",
      Self::Pass => "; fwd=bypass",
    }
  }
}

/// Headers that ask for something else than the whole answer.
const CONDITIONS: [header::HeaderName; 6] = [
  header::IF_MATCH,
  header::IF_NONE_MATCH,
  header::IF_MODIFIED_SINCE,
  header::IF_UNMODIFIED_SINCE,
  header::IF_RANGE,
  header::RANGE,
];

/// Whether only the server can say if it does what the client wants.
pub fn asks_to_check(headers: &HeaderMap) -> bool {
  [
    header::IF_MATCH,
    header::IF_UNMODIFIED_SINCE,
    header::IF_RANGE,
  ]
  .iter()
  .any(|name| headers.contains_key(name))
}

pub fn without_conditions(headers: &HeaderMap) -> HeaderMap {
  let mut headers = headers.clone();
  for name in &CONDITIONS {
    headers.remove(name);
  }
  headers
}

/// Asks whether an answer with these headers is still right. `false` if the server can't tell.
pub fn add_conditions(request: &mut HeaderMap, old: &HeaderMap) -> bool {
  let mut can_tell = false;
  for (from, to) in [
    (header::ETAG, header::IF_NONE_MATCH),
    (header::LAST_MODIFIED, header::IF_MODIFIED_SINCE),
  ] {
    if let Some(value) = old.get(from) {
      request.insert(to, value.clone());
      can_tell = true;
    }
  }
  can_tell
}

/// The headers of an answer after the server said with these that it is still right. `None` if it
/// means another one.
pub fn renew(old: &HeaderMap, new: &HeaderMap) -> Option<HeaderMap> {
  let plain = |headers: &HeaderMap| {
    let tag = headers.get(header::ETAG)?.as_bytes().to_vec();
    Some(tag.strip_prefix(b"W/").map(<[u8]>::to_vec).unwrap_or(tag))
  };
  if plain(new).is_some_and(|tag| plain(old) != Some(tag)) {
    return None;
  }
  let mut headers = old.clone();
  // It says how old the answer was then.
  headers.remove(header::AGE);
  for name in new.keys() {
    // They are about the body, and the one that we have stays.
    let stays = [
      header::CONTENT_ENCODING,
      header::CONTENT_LENGTH,
      header::CONTENT_RANGE,
      header::CONTENT_TYPE,
      header::ETAG,
    ];
    if stays.contains(name) {
      continue;
    }
    headers.remove(name);
    for value in new.get_all(name) {
      headers.append(name, value.clone());
    }
  }
  Some(headers)
}

/// The tags in a header, which has them with commas or spaces in between.
pub fn tags(headers: &HeaderMap, name: &header::HeaderName) -> Vec<String> {
  let lists = headers.get_all(name).iter();
  let lists = lists.filter_map(|value| value.to_str().ok());
  let tags = lists.flat_map(|list| list.split([',', ' ']));
  let tags = tags.filter(|tag| !tag.is_empty()).map(str::to_owned);
  // More of them only cost memory.
  tags.take(1000).collect()
}

/// Whether a server failed, so that an old answer is better than this one.
pub fn is_error(status: StatusCode) -> bool {
  matches!(status.as_u16(), 500 | 502 | 503 | 504)
}

/// An answer without `Date` gets one, because its age counts from there.
pub fn add_date(headers: &mut HeaderMap, now: SystemTime) {
  if read_date(headers, &header::DATE).is_none()
    && let Ok(date) = HeaderValue::from_str(&httpdate::fmt_http_date(now))
  {
    headers.insert(header::DATE, date);
  }
}
