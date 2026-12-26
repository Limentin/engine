use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::jwt::name_in;

/// How often the table is searched for sessions that are over.
const TIDY: Duration = Duration::from_secs(60);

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
      }),
      renewing: tokio::sync::Mutex::new(()),
      began: now,
    }
  }

  fn state(&self) -> MutexGuard<'_, State> {
    self.state.lock().unwrap_or_else(PoisonError::into_inner)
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
}

impl Sessions {
  pub fn new(most: usize, idle: Duration, longest: Duration, before: Option<&Self>) -> Self {
    let empty = || {
      Arc::new(Mutex::new(Table {
        sessions: HashMap::new(),
        tidied: Instant::now(),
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
    session.state().used = Instant::now();
    Some(session)
  }

  pub fn remove(&self, key: &str) -> Option<Arc<Session>> {
    self.all().sessions.remove(key)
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
    let before = all.sessions.len();
    all.sessions.retain(|_, session| !is_meant(session));
    before - all.sessions.len()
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
