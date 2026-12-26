use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::jwt::name_in;

/// How often the table is searched for sessions that are over.
const TIDY: Duration = Duration::from_secs(60);

/// How long a session that is over must not come back from another gateway.
const MOST_ENDED: usize = 10_000;

/// A session as other gateways get it.
#[derive(Clone, Deserialize, Serialize)]
pub struct Kept {
  claims: Value,
  access: Option<String>,
  refresh: Option<String>,
  id: Option<String>,
  /// All in milliseconds.
  good: u64,
  due_in: u64,
  unused: u64,
  age: u64,
}

/// What changed about a session. The first says it by its hash.
#[derive(Clone, Deserialize, Serialize)]
pub enum SessionNews {
  Is(String, Box<Kept>),
  Used(String),
  Over(String),
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Change {
  Used,
  Is,
  Over,
}

fn milliseconds(time: Duration) -> u64 {
  u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

fn ago(now: Instant, time: u64) -> Instant {
  now.checked_sub(Duration::from_millis(time)).unwrap_or(now)
}

/// Somebody who signed in.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Who {
  pub claims: Arc<Value>,
  pub user: Option<String>,
  /// For backends that want to ask for something in the name of the user.
  pub token: Option<String>,
}

/// What the provider gave us for a session.
#[derive(Clone, Default)]
pub struct Tokens {
  pub access: Option<String>,
  refresh: Option<String>,
  id: Option<String>,
  good: Duration,
}

impl Tokens {
  pub fn read(said: &Value, usual: Duration) -> Self {
    let text = |name: &str| said.get(name).and_then(Value::as_str).map(str::to_owned);
    let good = said.get("expires_in").and_then(Value::as_u64);
    let good = good.map_or(usual, Duration::from_secs);
    Self {
      access: text("access_token"),
      refresh: text("refresh_token"),
      id: text("id_token"),
      // A little early, so that a backend never gets one that ends on the way.
      good: good.saturating_sub(Duration::from_secs(10)),
    }
  }
}

pub struct Session {
  state: Mutex<State>,
  /// Only one request asks the provider, and the others wait.
  pub renewing: tokio::sync::Mutex<()>,
  began: Instant,
}

struct State {
  claims: Arc<Value>,
  tokens: Tokens,
  /// When the provider is asked again.
  due: Instant,
  used: Instant,
  /// When the other gateways heard that it is in use.
  told: Instant,
}

impl Session {
  pub fn new(claims: Value, tokens: Tokens) -> Self {
    let now = Instant::now();
    Self {
      state: Mutex::new(State {
        claims: Arc::new(claims),
        due: now + tokens.good,
        tokens,
        used: now,
        told: now,
      }),
      renewing: tokio::sync::Mutex::new(()),
      began: now,
    }
  }

  fn state(&self) -> MutexGuard<'_, State> {
    self.state.lock().unwrap_or_else(PoisonError::into_inner)
  }

  fn keep(&self) -> Kept {
    let now = Instant::now();
    let state = self.state();
    let since = |moment| milliseconds(now.saturating_duration_since(moment));
    Kept {
      claims: Value::clone(&state.claims),
      access: state.tokens.access.clone(),
      refresh: state.tokens.refresh.clone(),
      id: state.tokens.id.clone(),
      good: milliseconds(state.tokens.good),
      due_in: milliseconds(state.due.saturating_duration_since(now)),
      unused: since(state.used),
      age: since(self.began),
    }
  }

  fn from_kept(kept: Kept) -> Self {
    let now = Instant::now();
    let used = ago(now, kept.unused);
    Self {
      state: Mutex::new(State {
        claims: Arc::new(kept.claims),
        tokens: Tokens {
          access: kept.access,
          refresh: kept.refresh,
          id: kept.id,
          good: Duration::from_millis(kept.good),
        },
        due: now + Duration::from_millis(kept.due_in),
        used,
        told: used,
      }),
      renewing: tokio::sync::Mutex::new(()),
      began: ago(now, kept.age),
    }
  }

  pub fn is_due(&self) -> bool {
    Instant::now() >= self.state().due
  }

  pub fn wait(&self, time: Duration) {
    self.state().due = Instant::now() + time;
  }

  pub fn refresh_token(&self) -> Option<String> {
    self.state().tokens.refresh.clone()
  }

  pub fn id_token(&self) -> Option<String> {
    self.state().tokens.id.clone()
  }

  pub fn who(&self, user: &[String]) -> Option<Who> {
    let state = self.state();
    Some(Who {
      claims: Arc::clone(&state.claims),
      user: Some(name_in(&state.claims, user)?),
      token: state.tokens.access.clone(),
    })
  }

  /// Takes what the provider said now. `false` if it is about somebody else.
  pub fn renew(&self, new: Tokens, claims: Option<Value>) -> bool {
    let mut state = self.state();
    if let Some(new) = claims {
      if new.get("sub") != state.claims.get("sub") {
        return false;
      }
      let mut all = Value::clone(&state.claims);
      if let (Some(all), Value::Object(new)) = (all.as_object_mut(), new) {
        all.extend(new);
      }
      state.claims = Arc::new(all);
    }
    state.due = Instant::now() + new.good;
    // What it doesn't say stays as it was.
    state.tokens = Tokens {
      access: new.access.or(state.tokens.access.take()),
      refresh: new.refresh.or(state.tokens.refresh.take()),
      id: new.id.or(state.tokens.id.take()),
      good: new.good,
    };
    true
  }
}

/// All sessions, by the hash of what the browser has. Whoever reads the memory of the gateway for
/// its keys can't use them.
pub struct Sessions {
  all: Arc<Mutex<Table>>,
  most: usize,
  idle: Duration,
  longest: Duration,
}

struct Table {
  sessions: HashMap<String, Arc<Session>>,
  tidied: Instant,
  /// For the other gateways, if there are any.
  unsaid: Option<HashMap<String, Change>>,
  /// Another gateway may not know yet that they are over.
  ended: HashMap<String, Instant>,
}

impl Table {
  fn say(&mut self, key: &str, change: Change) {
    let Some(unsaid) = &mut self.unsaid else {
      return;
    };
    let known = unsaid.entry(key.to_owned()).or_insert(change);
    *known = change.max(*known);
    if change == Change::Over {
      if self.ended.len() >= MOST_ENDED {
        let some = self.ended.iter().take(16);
        let oldest = some.min_by_key(|(_, at)| **at).map(|(key, _)| key.clone());
        oldest.and_then(|oldest| self.ended.remove(&oldest));
      }
      self.ended.insert(key.to_owned(), Instant::now());
    }
  }
}

impl Sessions {
  pub fn new(most: usize, idle: Duration, longest: Duration, before: Option<&Self>) -> Self {
    let empty = || {
      Arc::new(Mutex::new(Table {
        sessions: HashMap::new(),
        tidied: Instant::now(),
        unsaid: None,
        ended: HashMap::new(),
      }))
    };
    Self {
      all: before.map_or_else(empty, |before| Arc::clone(&before.all)),
      most,
      idle,
      longest,
    }
  }

  fn all(&self) -> MutexGuard<'_, Table> {
    self.all.lock().unwrap_or_else(PoisonError::into_inner)
  }

  fn is_over(&self, session: &Session) -> bool {
    session.began.elapsed() >= self.longest || session.state().used.elapsed() >= self.idle
  }

  pub fn add(&self, key: String, session: Session) {
    let mut all = self.all();
    all.say(&key, Change::Is);
    self.insert(&mut all, key, session);
  }

  fn insert(&self, all: &mut Table, key: String, session: Session) {
    if all.sessions.len() >= self.most || all.tidied.elapsed() >= TIDY {
      all.sessions.retain(|_, session| !self.is_over(session));
      all.tidied = Instant::now();
    }
    while all.sessions.len() >= self.most {
      // The order in the map is random, so these few are too.
      let some = all.sessions.iter().take(16);
      let oldest = some.min_by_key(|(_, session)| session.state().used);
      let Some(oldest) = oldest.map(|(key, _)| key.clone()) else {
        break;
      };
      all.sessions.remove(&oldest);
    }
    all.sessions.insert(key, Arc::new(session));
  }

  pub fn find(&self, key: &str) -> Option<Arc<Session>> {
    let mut all = self.all();
    let session = Arc::clone(all.sessions.get(key)?);
    if self.is_over(&session) {
      all.sessions.remove(key);
      return None;
    }
    let is_told = {
      let mut state = session.state();
      state.used = Instant::now();
      let is_told = state.told.elapsed() < self.idle / 20;
      if !is_told {
        state.told = state.used;
      }
      is_told
    };
    if !is_told {
      all.say(key, Change::Used);
    }
    Some(session)
  }

  /// Something about it has changed.
  pub fn is_new(&self, key: &str) {
    self.all().say(key, Change::Is);
  }

  /// Whether the provider has to be asked before it can be used.
  pub fn is_due(&self, key: &str) -> bool {
    let session = self.all().sessions.get(key).map(Arc::clone);
    session.is_some_and(|session| session.is_due())
  }

  /// What changed since the last time, for the other gateways, or all there is.
  pub fn news(&self, everything: bool) -> Vec<SessionNews> {
    let mut all = self.all();
    let unsaid = all.unsaid.replace(HashMap::new()).unwrap_or_default();
    if everything {
      let is = all.sessions.iter();
      let is = is.map(|(key, session)| SessionNews::Is(key.clone(), Box::new(session.keep())));
      let over = all.ended.keys().cloned().map(SessionNews::Over);
      let news = is.chain(over).collect();
      // Those who are here already have not heard it.
      all.unsaid = Some(unsaid);
      return news;
    }
    let news = unsaid.into_iter().filter_map(|(key, change)| match change {
      Change::Over => Some(SessionNews::Over(key)),
      Change::Used => Some(SessionNews::Used(key)),
      Change::Is => {
        let session = all.sessions.get(&key)?;
        Some(SessionNews::Is(key, Box::new(session.keep())))
      }
    });
    news.collect()
  }

  /// Hears from another gateway.
  pub fn hear(&self, news: SessionNews) {
    let mut all = self.all();
    match news {
      SessionNews::Over(key) => {
        all.sessions.remove(&key);
      }
      SessionNews::Used(key) => {
        if let Some(session) = all.sessions.get(&key) {
          let mut state = session.state();
          state.used = Instant::now();
          state.told = state.used;
        }
      }
      SessionNews::Is(key, kept) => {
        let longest = self.longest;
        all.ended.retain(|_, at| at.elapsed() < longest);
        if all.ended.contains_key(&key) {
          all.say(&key, Change::Over);
          return;
        }
        let new = Session::from_kept(*kept);
        let known = all.sessions.get(&key);
        // The one that was renewed last has the tokens that are still good.
        let is_older = known.is_some_and(|known| known.state().due >= new.state().due);
        if !is_older && !self.is_over(&new) {
          self.insert(&mut all, key, new);
        }
      }
    }
  }

  pub fn remove(&self, key: &str) -> Option<Arc<Session>> {
    let mut all = self.all();
    let session = all.sessions.remove(key)?;
    all.say(key, Change::Over);
    Some(session)
  }

  /// Ends those with this value. Returns how many there were.
  pub fn end(&self, name: &str, value: &str) -> usize {
    self.end_where(|session| {
      let claims = Arc::clone(&session.state().claims);
      claims.get(name).and_then(Value::as_str) == Some(value)
    })
  }

  pub fn end_where(&self, is_meant: impl Fn(&Session) -> bool) -> usize {
    let mut all = self.all();
    let meant = all.sessions.iter().filter(|(_, session)| is_meant(session));
    let meant: Vec<String> = meant.map(|(key, _)| key.clone()).collect();
    for key in &meant {
      all.sessions.remove(key);
      all.say(key, Change::Over);
    }
    meant.len()
  }

  pub fn count(&self) -> usize {
    self.all().sessions.len()
  }
}

#[cfg(test)]
mod tests {
  use serde_json::json;

  use super::*;

  fn session(sub: &str) -> Session {
    Session::new(json!({ "sub": sub }), Tokens::default())
  }

  #[test]
  fn there_are_never_more_than_allowed() {
    let hour = Duration::from_secs(3600);
    let sessions = Sessions::new(10, hour, hour, None);
    for number in 0..100 {
      sessions.add(number.to_string(), session("kim"));
    }
    assert_eq!(sessions.count(), 10);
    assert!(sessions.find("99").is_some());
    assert_eq!(sessions.end("sub", "lee"), 0);
    assert_eq!(sessions.end("sub", "kim"), 10);
  }

  #[test]
  fn a_session_ends_by_itself() {
    let hour = Duration::from_secs(3600);
    for (idle, longest) in [(Duration::ZERO, hour), (hour, Duration::ZERO)] {
      let sessions = Sessions::new(10, idle, longest, None);
      sessions.add("a".to_owned(), session("kim"));
      assert!(sessions.find("a").is_none());
      assert_eq!(sessions.count(), 0);
    }
  }

  #[test]
  fn a_renewal_is_never_about_somebody_else() {
    let session = session("kim");
    assert!(!session.renew(Tokens::default(), Some(json!({"sub": "lee"}))));
    assert!(session.renew(Tokens::default(), Some(json!({"sub": "kim", "x": 1}))));
    let who = session.who(&["sub".to_owned()]).expect("somebody");
    assert_eq!(*who.claims, json!({"sub": "kim", "x": 1}));
  }
}
