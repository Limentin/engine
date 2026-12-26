//! What may be kept, and how long it is fresh (RFC 9111).

use std::time::{Duration, SystemTime};

use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use limentin_config::Caching;
use limentin_request::read_date;

/// More seconds mean the same: for ever.
const LONGEST: u64 = 1 << 40;

/// A `Cache-Control` for shared caches only (RFC 9213). If it is there, the other one doesn't count.
const FOR_US: HeaderName = HeaderName::from_static("cdn-cache-control");

/// The entries of a `Cache-Control`, or of a header like it.
struct Directives(Vec<(String, Option<String>)>);

impl Directives {
  fn read(headers: &HeaderMap, name: &HeaderName) -> Self {
    let mut all = Vec::new();
    for value in headers.get_all(name) {
      let text = String::from_utf8_lossy(value.as_bytes());
      let mut quoted = false;
      let entries = text.split(|letter| {
        quoted ^= letter == '"';
        letter == ',' && !quoted
      });
      for entry in entries {
        let (name, value) = match entry.split_once('=') {
          Some((name, value)) => (name, Some(value.trim().trim_matches('"').to_owned())),
          None => (entry, None),
        };
        all.push((name.trim().to_ascii_lowercase(), value));
      }
    }
    Self(all)
  }

  /// What the server says to us, and whether it is only for caches like us.
  fn of_server(answer: &HeaderMap) -> (Self, bool) {
    match Self::read_strictly(answer, &FOR_US) {
      Some(said) => (said, true),
      None => (Self::read(answer, &header::CACHE_CONTROL), false),
    }
  }

  /// A dictionary as in RFC 9651. If any part of it is wrong, nothing of it counts.
  fn read_strictly(headers: &HeaderMap, name: &HeaderName) -> Option<Self> {
    let lists = headers.get_all(name).iter().map(HeaderValue::to_str);
    let list = lists.collect::<Result<Vec<_>, _>>().ok()?.join(",");
    if list.trim().is_empty() {
      return None;
    }
    let mut all: Vec<(String, Option<String>)> = Vec::new();
    for entry in list.split(',') {
      let entry = entry.trim_matches([' ', '\t']);
      let (entry, _) = entry.split_once(';').unwrap_or((entry, ""));
      let (name, value) = match entry.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (entry, None),
      };
      let mut letters = name.bytes();
      let is_first = |byte: u8| byte.is_ascii_lowercase() || byte == b'*';
      let is_other = |byte: u8| is_first(byte) || byte.is_ascii_digit() || b"_-.".contains(&byte);
      if !letters.next().is_some_and(is_first) || !letters.all(is_other) {
        return None;
      }
      // The names that we know have numbers or nothing.
      let is_valid = value.is_none_or(|value| {
        let quoted = value
          .strip_prefix('"')
          .and_then(|rest| rest.strip_suffix('"'));
        let is_word = |word: &str| {
          let letters = |byte: u8| byte.is_ascii_alphanumeric() || b"-_.*/:?".contains(&byte);
          !word.is_empty() && word.bytes().all(letters)
        };
        quoted.is_some_and(|text| !text.contains('"')) || is_word(value)
      });
      if !is_valid {
        return None;
      }
      // The last one counts.
      all.retain(|(other, _)| other != name);
      all.push((name.to_owned(), value.map(str::to_owned)));
    }
    // A time that is no number says nothing.
    all.retain(|(name, value)| {
      let is_time = name.ends_with("max-age") || name.starts_with("stale-");
      !is_time || value.as_deref().and_then(number).is_some()
    });
    Some(Self(all))
  }

  fn has(&self, name: &str) -> bool {
    self.0.iter().any(|(other, _)| other == name)
  }

  /// Of several, the first one counts. What is no number means that nothing is fresh.
  fn time(&self, name: &str) -> Option<Duration> {
    let (_, value) = self.0.iter().find(|(other, _)| other == name)?;
    Some(Duration::from_secs(
      value.as_deref().and_then(number).unwrap_or(0),
    ))
  }
}

fn number(text: &str) -> Option<u64> {
  let is_number = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
  is_number.then(|| text.parse().unwrap_or(LONGEST).min(LONGEST))
}

/// What a client says about how fresh its answer has to be.
#[derive(Debug, Default)]
pub struct Wish {
  pub no_store: bool,
  pub only_if_cached: bool,
  no_cache: bool,
  max_age: Option<Duration>,
  min_fresh: Duration,
  max_stale: Option<Duration>,
}

impl Wish {
  pub fn read(headers: &HeaderMap) -> Self {
    let said = Directives::read(headers, &header::CACHE_CONTROL);
    let old = Directives::read(headers, &header::PRAGMA);
    Self {
      no_store: said.has("no-store"),
      only_if_cached: said.has("only-if-cached"),
      no_cache: said.has("no-cache") || (said.0.is_empty() && old.has("no-cache")),
      max_age: said.time("max-age"),
      min_fresh: said.time("min-fresh").unwrap_or_default(),
      max_stale: said.0.iter().find_map(|(name, value)| {
        // Without a number, any age will do.
        let time = value.as_deref().map_or(Some(LONGEST), number);
        (name == "max-stale").then(|| Duration::from_secs(time.unwrap_or(0)))
      }),
    }
  }
}

/// How long an answer can be used.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Freshness {
  pub received: SystemTime,
  /// How old it was then, because it came through other caches or took its time.
  pub age: Duration,
  pub lifetime: Duration,
  /// How long after that, when the server can't give a new one.
  pub on_error: Duration,
  /// How long after that, while a new one is on its way.
  pub while_refresh: Duration,
  /// The server wants to be asked each time.
  pub always_asks: bool,
  /// Nothing old, whatever the client says.
  pub strict: bool,
  /// The server said nothing, so it isn't for clients who may see something of their own.
  pub is_guess: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
  Fresh,
  Old { while_refresh: bool, on_error: bool },
}

impl Freshness {
  pub fn age(&self, now: SystemTime) -> Duration {
    // A clock that was set back makes nothing younger than it was.
    self.age + now.duration_since(self.received).unwrap_or_default()
  }

  pub fn state(&self, now: SystemTime, wish: &Wish) -> State {
    let age = self.age(now);
    let asks = self.always_asks || wish.no_cache;
    let is_young = wish.max_age.is_none_or(|most| age <= most);
    let late = (age + wish.min_fresh).saturating_sub(self.lifetime);
    let is_fresh = age + wish.min_fresh < self.lifetime;
    let is_accepted = !self.strict && wish.max_stale.is_some_and(|most| late <= most);
    if !asks && is_young && (is_fresh || is_accepted) {
      return State::Fresh;
    }
    let past = age.saturating_sub(self.lifetime);
    let is_pressed = asks || !is_young || !wish.min_fresh.is_zero();
    State::Old {
      while_refresh: !is_pressed && past < self.while_refresh,
      on_error: past < self.on_error,
    }
  }
}

/// Whether the client says who it is.
pub fn may_be_personal(request: &HeaderMap) -> bool {
  request.contains_key(header::COOKIE) || request.contains_key(header::AUTHORIZATION)
}

/// What an answer is judged by.
pub struct Case<'a> {
  pub rules: &'a Caching,
  /// What the client sent.
  pub request: &'a HeaderMap,
  pub status: StatusCode,
  pub answer: &'a HeaderMap,
  /// When the server was asked, and when it answered.
  pub asked: SystemTime,
  pub now: SystemTime,
}

/// `None` if nobody else may get this answer.
pub fn judge(case: &Case) -> Option<Freshness> {
  let Case { rules, answer, .. } = *case;
  let status = u64::from(case.status.as_u16());
  let is_final = status >= 200 && case.status != StatusCode::NOT_MODIFIED;
  // A cookie is for one visitor.
  let is_personal = answer.contains_key(header::SET_COOKIE);
  let varies = answer.get_all(header::VARY).iter();
  let mut varies = varies.flat_map(|value| value.as_bytes().split(|byte| *byte == b','));
  if !is_final || is_personal || varies.any(|name| name.trim_ascii() == b"*") {
    return None;
  }
  let (said, is_for_us) = Directives::of_server(answer);
  let forced = rules.ignores_server;
  if !forced && (said.has("no-store") || said.has("private")) {
    return None;
  }
  let for_all = ["public", "s-maxage", "must-revalidate"];
  if case.request.contains_key(header::AUTHORIZATION) && !for_all.iter().any(|name| said.has(name))
  {
    return None;
  }
  let usual = rules.seconds.iter();
  let mut usual = usual.filter(|((from, to), _)| (*from..=*to).contains(&status));
  // What the config says is a guess about all visitors. With a cookie, the answer may be about one.
  let is_anonymous = !may_be_personal(case.request);
  let usual = usual.next().map(|(_, time)| *time);
  let usual = usual.filter(|_| is_anonymous);
  let theirs = theirs(&said, answer, is_for_us, case.now);
  let is_guess = forced || theirs.is_none();
  let always_asks = !forced && said.has("no-cache");
  let lifetime = if forced {
    usual?
  } else if always_asks {
    theirs.unwrap_or_default()
  } else {
    theirs.or(usual)?
  };
  let checkable = answer.contains_key(header::ETAG) || answer.contains_key(header::LAST_MODIFIED);
  let strict = !forced && (said.has("must-revalidate") || said.has("proxy-revalidate"));
  let extra = |name: &str, own: Option<Duration>| {
    if strict {
      return Duration::ZERO;
    }
    let theirs = said.time(name).filter(|_| !forced);
    theirs.or(own).unwrap_or_default()
  };
  let freshness = Freshness {
    received: case.now,
    age: age(case),
    lifetime,
    on_error: extra("stale-if-error", rules.stale_on_error),
    while_refresh: extra("stale-while-revalidate", rules.stale_while_refresh),
    always_asks,
    strict: strict || said.has("s-maxage"),
    is_guess,
  };
  let is_useful = (!always_asks && !lifetime.is_zero())
    || checkable
    || freshness.on_error.max(freshness.while_refresh) > Duration::ZERO;
  is_useful.then_some(freshness)
}

/// The lifetime that the server gives an answer.
fn theirs(
  said: &Directives,
  answer: &HeaderMap,
  is_for_us: bool,
  now: SystemTime,
) -> Option<Duration> {
  if let Some(time) = said.time("s-maxage").or_else(|| said.time("max-age")) {
    return Some(time);
  }
  if is_for_us || !answer.contains_key(header::EXPIRES) {
    return None;
  }
  let from = read_date(answer, &header::DATE).unwrap_or(now);
  // What is no date, such as `0`, is long over.
  let until = read_date(answer, &header::EXPIRES);
  Some(until.map_or(Duration::ZERO, |until| {
    until.duration_since(from).unwrap_or_default()
  }))
}

fn age(case: &Case) -> Duration {
  let told = case.answer.get(header::AGE).and_then(|value| {
    let first = value.to_str().ok()?.split(',').next()?;
    number(first.trim()).map(Duration::from_secs)
  });
  let way = case.now.duration_since(case.asked).unwrap_or_default();
  let since = read_date(case.answer, &header::DATE)
    .and_then(|date| case.now.duration_since(date).ok())
    // Dates have no parts of a second.
    .map(|since| Duration::from_secs(since.as_secs()));
  since
    .unwrap_or_default()
    .max(told.map(|told| told + way).unwrap_or_default())
}

#[cfg(test)]
mod tests {
  use super::*;

  fn headers(list: &[(&'static str, &str)]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in list {
      headers.append(*name, HeaderValue::from_str(value).expect(value));
    }
    headers
  }

  fn rules() -> Caching {
    Caching {
      cache: "c".try_into().expect("a name"),
      seconds: vec![((200, 200), Duration::from_mins(1))],
      ignores_server: false,
      key: Vec::new(),
      without_query: Vec::new(),
      without_cookies: false,
      without_headers: Vec::new(),
      stale_on_error: None,
      stale_while_refresh: None,
      parts: None,
      obeys_clients: false,
      tags: HeaderName::from_static("cache-tag"),
      tells: false,
    }
  }

  fn judged(
    rules: &Caching,
    request: &[(&'static str, &str)],
    status: u16,
    answer: &[(&'static str, &str)],
  ) -> Option<Freshness> {
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(784_111_777);
    judge(&Case {
      rules,
      request: &headers(request),
      status: StatusCode::from_u16(status).expect("a status"),
      answer: &headers(answer),
      asked: now - Duration::from_secs(2),
      now,
    })
  }

  fn seconds(answer: &[(&'static str, &str)]) -> Option<u64> {
    judged(&rules(), &[], 200, answer).map(|fresh| fresh.lifetime.as_secs())
  }

  const DATE: (&str, &str) = ("date", "Sun, 06 Nov 1994 08:49:37 GMT");

  #[test]
  fn the_server_says_how_long() {
    let cached = |value: &'static str| seconds(&[("cache-control", value)]);
    assert_eq!(cached("max-age=5"), Some(5));
    assert_eq!(cached("MAX-AGE=\"5\", s-maxage=7"), Some(7));
    assert_eq!(cached("max-age=99999999999999999999"), Some(LONGEST));
    assert_eq!(cached("max-age=5, max-age=9"), Some(5));
    assert_eq!(cached("max-age=-5"), None);
    assert_eq!(cached("x=\"max-age=5, no-store\", max-age=6"), Some(6));
    assert_eq!(cached("public"), Some(60));
    let expires = ("expires", "Sun, 06 Nov 1994 08:49:47 GMT");
    assert_eq!(seconds(&[DATE, expires]), Some(10));
    assert_eq!(seconds(&[DATE, ("expires", "0")]), None);
    assert_eq!(seconds(&[]), Some(60));
  }

  #[test]
  fn a_server_can_say_something_else_to_shared_caches() {
    let both = |ours: &str, others: &str| {
      let expires = ("expires", "Sun, 06 Nov 1994 08:49:47 GMT");
      seconds(&[
        DATE,
        expires,
        ("cdn-cache-control", ours),
        ("cache-control", others),
      ])
    };
    assert_eq!(both("max-age=5", "no-store"), Some(5));
    assert_eq!(both("no-store", "max-age=5"), None);
    assert_eq!(
      both("max-age=5;a=1, x=\"b\", max-age=6", "max-age=1"),
      Some(6)
    );
    // Broken, so the usual one counts.
    for broken in [
      "",
      "max-age=5, &",
      "Max-Age=5",
      "max-age =5",
      "max-age=5, x=\"",
      "a=,b",
    ] {
      assert_eq!(both(broken, "max-age=1"), Some(1), "{broken}");
    }
    assert_eq!(both("max-age=\"5\"", "max-age=1"), Some(60));
  }

  #[test]
  fn what_is_for_one_client_is_not_kept() {
    let fresh = ("cache-control", "max-age=5");
    for more in [
      ("cache-control", "no-store"),
      ("cache-control", "Private"),
      ("set-cookie", "a=b"),
      ("vary", "accept, *"),
    ] {
      assert_eq!(seconds(&[fresh, more]), None, "{more:?}");
    }
    let with =
      |name, answer: &[(&'static str, &str)]| judged(&rules(), &[(name, "x")], 200, answer);
    assert!(with("authorization", &[fresh]).is_none());
    assert!(with("authorization", &[fresh, ("cache-control", "public")]).is_some());
    // The server knows about the cookie, and the config does not.
    assert!(with("cookie", &[fresh]).is_some());
    assert!(with("cookie", &[]).is_none());
  }

  #[test]
  fn a_config_can_count_more_than_the_server() {
    let mut rules = rules();
    rules.ignores_server = true;
    let answer = [("cache-control", "no-store, max-age=5")];
    let fresh = judged(&rules, &[], 200, &answer).expect("kept");
    assert_eq!(fresh.lifetime.as_secs(), 60);
    assert!(judged(&rules, &[], 404, &answer).is_none());
    assert!(judged(&rules, &[], 200, &[("set-cookie", "a=b")]).is_none());
  }

  #[test]
  fn an_answer_ages_on_its_way() {
    let age = |answer: &[(&'static str, &str)]| {
      let answer = [answer, &[("cache-control", "max-age=60")]].concat();
      judged(&rules(), &[], 200, &answer).map(|fresh| fresh.age.as_secs())
    };
    assert_eq!(age(&[]), Some(0));
    assert_eq!(age(&[("age", "10")]), Some(12));
    assert_eq!(age(&[("date", "Sun, 06 Nov 1994 08:49:07 GMT")]), Some(30));
    assert_eq!(age(&[("age", "10"), ("age", "x")]), Some(12));
  }

  #[test]
  fn old_answers_have_their_uses() {
    let state = |control: &str, age: u64, wish: &str| {
      let answer = [("cache-control", control), ("etag", "\"a\"")];
      let fresh = judged(&rules(), &[], 200, &answer).expect("kept");
      let wish = Wish::read(&headers(&[("cache-control", wish)]));
      fresh.state(fresh.received + Duration::from_secs(age), &wish)
    };
    let old = |while_refresh, on_error| State::Old {
      while_refresh,
      on_error,
    };
    let both = "max-age=10, stale-while-revalidate=5, stale-if-error=20";
    assert_eq!(state(both, 9, ""), State::Fresh);
    assert_eq!(state(both, 10, ""), old(true, true));
    assert_eq!(state(both, 16, ""), old(false, true));
    assert_eq!(state(both, 31, ""), old(false, false));
    let strict = "max-age=10, stale-if-error=20, must-revalidate";
    assert_eq!(state(strict, 11, "max-stale"), old(false, false));
    assert_eq!(state("max-age=10, no-cache", 1, ""), old(false, false));
    assert_eq!(state("max-age=10", 5, "no-cache"), old(false, false));
    assert_eq!(state("max-age=10", 5, "max-age=4"), old(false, false));
    assert_eq!(state("max-age=10", 5, "min-fresh=6"), old(false, false));
    assert_eq!(state("max-age=10", 15, "max-stale"), State::Fresh);
    assert_eq!(state("max-age=10", 15, "max-stale=4"), old(false, false));
    assert_eq!(state("s-maxage=10", 15, "max-stale=9"), old(false, false));
  }
}
