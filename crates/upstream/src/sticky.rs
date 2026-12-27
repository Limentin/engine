//! How a client gets back to the server it had before.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use http::{HeaderMap, HeaderValue, header};
use limentin_base::{Name, Place};
use limentin_config::Key;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

/// Longer keys aren't kept, so that clients can't fill the memory.
const LONGEST_KEY: usize = 256;

/// Signs sticky cookies.
#[derive(Clone)]
pub struct Secret(Vec<u8>);

impl From<[u8; 32]> for Secret {
  fn from(key: [u8; 32]) -> Self {
    Self(key.to_vec())
  }
}

impl Secret {
  /// The content of a file, or a new one that lasts until the gateway stops.
  ///
  /// # Errors
  /// When the file can't be read or is too short to be a secret.
  pub fn load(file: Option<&Path>) -> Result<Self, String> {
    let Some(path) = file else {
      let mut bytes = vec![0; 32];
      getrandom::fill(&mut bytes).map_err(|error| format!("no random numbers: {error}"))?;
      return Ok(Self(bytes));
    };
    let text = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let secret = text.trim_ascii();
    if secret.len() < 32 {
      return Err(format!(
        "{}: a cookie secret needs at least 32 characters",
        path.display()
      ));
    }
    Ok(Self(secret.to_vec()))
  }

  /// What the cookie of a server says. It names nobody, and a client can't make one up.
  pub fn token(&self, pool: &Name, server: Place) -> String {
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(&self.0) else {
      // An HMAC takes keys of every length.
      return String::new();
    };
    mac.update(format!("{pool} {server}").as_bytes());
    let code = mac.finalize().into_bytes();
    code
      .iter()
      .take(16)
      .map(|byte| format!("{byte:02x}"))
      .collect()
  }
}

/// The value of a cookie in a request.
pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
  headers
    .get_all(header::COOKIE)
    .iter()
    .filter_map(|value| value.to_str().ok())
    .flat_map(|value| value.split(';'))
    .filter_map(|pair| pair.split_once('='))
    .find(|(other, _)| other.trim() == name)
    .map(|(_, value)| value.trim())
}

/// The value that an answer gives to a cookie.
pub fn new_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
  headers
    .get_all(header::SET_COOKIE)
    .iter()
    .filter_map(|value| value.to_str().ok())
    .filter_map(|value| value.split(';').next()?.split_once('='))
    .find(|(other, _)| other.trim() == name)
    .map(|(_, value)| value.trim())
}

pub fn set_cookie(name: &str, token: &str, lifetime: Option<Duration>) -> Option<HeaderValue> {
  let age = lifetime
    .map(|lifetime| format!("; Max-Age={}", lifetime.as_secs()))
    .unwrap_or_default();
  HeaderValue::from_str(&format!(
    "{name}={token}; Path=/; HttpOnly; SameSite=Lax{age}"
  ))
  .ok()
}

/// What tells clients apart, read from a request. `None` when the request doesn't have it.
pub fn key(key: &Key, client: IpAddr, path: &str, headers: &HeaderMap) -> Option<String> {
  let value = match key {
    Key::Client => return Some(client.to_canonical().to_string()),
    Key::Path => path,
    Key::Header(name) => headers.get(name)?.to_str().ok()?,
    Key::Cookie(name) => cookie(headers, name)?,
  };
  (!value.is_empty()).then(|| value.to_owned())
}

struct Entry {
  server: Place,
  /// In milliseconds since 1970. When two gateways chose at the same time, the later one is right.
  chosen: u64,
  until: Instant,
  /// When the others were told last.
  said: Instant,
}

/// Which client went where, as gateways tell each other.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct StickyNews {
  key: String,
  server: SocketAddr,
  chosen: u64,
}

/// Which client went where. It never holds more than `most` entries.
pub struct Table {
  entries: HashMap<String, Entry>,
  /// Whose server the other gateways don't know yet, if there are any.
  unsaid: Option<HashSet<String>>,
  most: usize,
  lifetime: Duration,
}

impl Table {
  pub fn new(most: usize, lifetime: Duration) -> Self {
    Self {
      entries: HashMap::new(),
      unsaid: None,
      most,
      lifetime,
    }
  }

  /// After a reload that changed the limits.
  pub fn resize(&mut self, most: usize, lifetime: Duration) {
    self.most = most;
    self.lifetime = lifetime;
  }

  pub fn len(&self) -> usize {
    self.entries.len()
  }

  /// Every use makes an entry live longer.
  pub fn find(&mut self, key: &str, now: Instant) -> Option<Place> {
    let entry = self.entries.get_mut(key)?;
    if entry.until <= now {
      self.entries.remove(key);
      return None;
    }
    entry.until = now + self.lifetime;
    let server = entry.server;
    // The others have to know now and then that it is still in use.
    if now.duration_since(entry.said) > self.lifetime / 4 {
      entry.said = now;
      self.say(key);
    }
    Some(server)
  }

  fn say(&mut self, key: &str) {
    if let Some(unsaid) = self.unsaid.as_mut().filter(|all| all.len() < self.most) {
      unsaid.insert(key.to_owned());
    }
  }

  /// What the other gateways don't know yet, or everything.
  pub fn news(&mut self, everything: bool, now: Instant) -> Vec<StickyNews> {
    // A Unix socket of this computer is nothing to the others.
    let news = |(key, entry): (&String, &Entry)| {
      Some(StickyNews {
        key: key.clone(),
        server: entry.server.ip()?,
        chosen: entry.chosen,
      })
    };
    if everything {
      let all = self.entries.iter().filter(|(_, entry)| entry.until > now);
      return all.filter_map(news).collect();
    }
    let unsaid = self.unsaid.replace(HashSet::new()).unwrap_or_default();
    let unsaid = unsaid
      .iter()
      .filter_map(|key| self.entries.get_key_value(key));
    unsaid.filter_map(news).collect()
  }

  /// Hears from another gateway.
  pub fn hear(&mut self, news: StickyNews, now: Instant) {
    let known = self
      .entries
      .get(&news.key)
      .filter(|entry| entry.until > now);
    let server = Place::Ip(news.server);
    if known.is_none_or(|known| (known.chosen, known.server) <= (news.chosen, server)) {
      self.put(&news.key, server, news.chosen, now);
    }
  }

  pub fn keep(&mut self, key: &str, server: Place, now: Instant) {
    let same = self.entries.get(key).filter(|entry| entry.server == server);
    if same.is_some_and(|entry| entry.until > now) {
      self.find(key, now);
      return;
    }
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    let since = since.map_or(0, |since| since.as_millis());
    if self.put(key, server, u64::try_from(since).unwrap_or(0), now) {
      self.say(key);
    }
  }

  fn put(&mut self, key: &str, server: Place, chosen: u64, now: Instant) -> bool {
    if key.is_empty() || key.len() > LONGEST_KEY {
      return false;
    }
    let entry = Entry {
      server,
      chosen,
      until: now + self.lifetime,
      said: now,
    };
    if let Some(known) = self.entries.get_mut(key) {
      *known = entry;
      return true;
    }
    if self.entries.len() >= self.most {
      self.make_room(now);
    }
    self.entries.insert(key.to_owned(), entry);
    true
  }

  /// Drops what has expired. If that is little, the oldest too, so that a full table isn't searched
  /// again for each new client.
  fn make_room(&mut self, now: Instant) {
    self.entries.retain(|_, entry| entry.until > now);
    let spare = (self.most / 10).max(1);
    if self.entries.len() + spare <= self.most {
      return;
    }
    let mut ends: Vec<Instant> = self.entries.values().map(|entry| entry.until).collect();
    ends.sort_unstable();
    let surplus = (self.entries.len() + spare).saturating_sub(self.most);
    let Some(last) = surplus.checked_sub(1).and_then(|index| ends.get(index)) else {
      return;
    };
    let mut left = surplus;
    self.entries.retain(|_, entry| {
      let goes = left > 0 && entry.until <= *last;
      left -= usize::from(goes);
      !goes
    });
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn headers(name: http::HeaderName, values: &[&'static str]) -> HeaderMap {
    values
      .iter()
      .map(|value| (name.clone(), HeaderValue::from_static(value)))
      .collect()
  }

  fn server(port: u16) -> Place {
    Place::Ip(([10, 0, 0, 1], port).into())
  }

  #[test]
  fn finds_a_cookie_by_its_whole_name() {
    let map = headers(header::COOKIE, &["ab=1; b=2", " c = 3 "]);
    assert_eq!(cookie(&map, "b"), Some("2"));
    assert_eq!(cookie(&map, "c"), Some("3"));
    assert_eq!(cookie(&map, "a"), None);
    let map = headers(header::SET_COOKIE, &["x=1; Path=/", "s=v2; HttpOnly"]);
    assert_eq!(new_cookie(&map, "s"), Some("v2"));
    assert_eq!(new_cookie(&map, "Path"), None);
  }

  #[test]
  fn a_token_depends_on_secret_pool_and_server() {
    let one = Secret(vec![1; 32]);
    let pool = Name::try_from("p").expect("a name");
    let token = one.token(&pool, server(1));
    assert_eq!(token.len(), 32);
    assert_eq!(token, one.token(&pool, server(1)));
    assert_ne!(token, one.token(&pool, server(2)));
    assert_ne!(token, Secret(vec![2; 32]).token(&pool, server(1)));
    assert_ne!(
      token,
      one.token(&Name::try_from("q").expect("a name"), server(1))
    );
  }

  #[test]
  fn an_entry_lives_as_long_as_it_is_used() {
    let start = Instant::now();
    let second = Duration::from_secs(1);
    let mut table = Table::new(10, second * 10);
    table.keep("a", server(1), start);
    assert_eq!(table.find("a", start + second * 9), Some(server(1)));
    assert_eq!(table.find("a", start + second * 18), Some(server(1)));
    assert_eq!(table.find("a", start + second * 28), None);
    assert_eq!(table.len(), 0);
  }

  #[test]
  fn two_gateways_send_a_client_to_the_same_server() {
    let now = Instant::now();
    let table = || Table::new(10, Duration::from_secs(8));
    let (mut one, mut other) = (table(), table());
    assert!(one.news(false, now).is_empty());
    one.keep("a", server(1), now);
    let news = one.news(false, now);
    assert_eq!(news.len(), 1);
    assert!(one.news(false, now).is_empty(), "it is told once");
    news.iter().for_each(|news| other.hear(news.clone(), now));
    assert_eq!(other.find("a", now), Some(server(1)));
    assert!(other.news(false, now).is_empty(), "it isn't its own");
    assert_eq!(other.news(true, now), news);
    // Both chose at once: afterwards they agree.
    let choice = |port, chosen| StickyNews {
      key: "b".to_owned(),
      server: server(port).ip().expect("an address"),
      chosen,
    };
    one.hear(choice(1, 5), now);
    one.hear(choice(2, 6), now);
    other.hear(choice(2, 6), now);
    other.hear(choice(1, 5), now);
    assert_eq!(one.find("b", now), other.find("b", now));
    // It is still in use, and the other one hears of it.
    let later = now + Duration::from_secs(3);
    one.find("a", later);
    assert_eq!(one.news(false, later).len(), 1);
  }

  #[test]
  fn a_full_table_drops_the_oldest() {
    let start = Instant::now();
    let mut table = Table::new(20, Duration::from_secs(1000));
    for number in 0..1000_u32 {
      let now = start + Duration::from_millis(u64::from(number));
      table.keep(&number.to_string(), server(1), now);
      assert!(table.len() <= 20);
    }
    let end = start + Duration::from_secs(1);
    assert!(table.find("999", end).is_some());
    assert!(table.find("990", end).is_some());
    assert!(table.find("900", end).is_none());
  }

  #[test]
  fn keys_that_are_too_long_are_not_kept() {
    let mut table = Table::new(10, Duration::from_secs(1));
    table.keep(&"x".repeat(LONGEST_KEY + 1), server(1), Instant::now());
    assert_eq!(table.len(), 0);
  }
}
